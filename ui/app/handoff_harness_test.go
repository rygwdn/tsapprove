package app

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"testing"

	"github.com/dop251/goja"
	"github.com/dop251/goja_nodejs/require"
	"github.com/dop251/goja_nodejs/url"
)

const harnessOrigin = "https://host.tailnet.ts.net"
const commonJS = `"use strict"; class Response { constructor(b){this._body=String(b)} async json(){return JSON.parse(this._body)} async text(){return this._body} }; globalThis.Response=Response; globalThis.caches={open:async()=>({put:async(k,r)=>__put(String(k),r._body),match:async(k)=>{let b=__get(String(k));return b===""?null:new Response(b)},delete:async(k)=>__del(String(k))})};`
const swJS = `"use strict"; globalThis.self=globalThis; self.location={origin:__ORIGIN}; const h={}; self.addEventListener=(k,f)=>h[k]=f; globalThis.h=h; const posted=[],focused=[],opened=[],cs=[]; globalThis.posted=posted;globalThis.focused=focused;globalThis.opened=opened;for(let i=0;i<__count;i++)cs.push({url:__ORIGIN+"/",postMessage:m=>posted.push(m),focus:async()=>focused.push(true)});self.clients={matchAll:async()=>cs,openWindow:async u=>{opened.push(u);return null}};`
const pageJS = `"use strict"; globalThis.window=globalThis;globalThis.assigned=[];globalThis.handlers={};globalThis.timers=[];globalThis.location={origin:__ORIGIN,href:__ORIGIN+"/",assign:u=>assigned.push(String(u))};globalThis.navigator={serviceWorker:{register:async()=>({}),addEventListener:(k,f)=>handlers[k]=f}};globalThis.EventSource=function(){this.addEventListener=()=>{}};globalThis.document={getElementById:()=>null};globalThis.setTimeout=f=>{timers.push(f);return timers.length};`

type handoffRecord struct {
	URL string `json:"url"`
	At  int64  `json:"at"`
}

func runJS(t *testing.T, v *goja.Runtime, n, s string) {
	t.Helper()
	p, e := goja.Compile(n, s, true)
	if e != nil {
		t.Fatalf("compile %s: %v", n, e)
	}
	if _, e = v.RunProgram(p); e != nil {
		t.Fatalf("run %s: %v", n, e)
	}
}
func source(t *testing.T, n string) string {
	t.Helper()
	f, e := staticSub.Open(n)
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	b, e := io.ReadAll(f)
	if e != nil {
		t.Fatal(e)
	}
	return string(b)
}
func base(t *testing.T, c map[string]string) *goja.Runtime {
	t.Helper()
	v := goja.New()
	require.NewRegistry().Enable(v)
	url.Enable(v)
	v.Set("__get", func(k string) string { return c[k] })
	v.Set("__put", func(k, b string) { c[k] = b })
	v.Set("__del", func(k string) bool { _, ok := c[k]; delete(c, k); return ok })
	runJS(t, v, "common.js", commonJS)
	return v
}
func worker(t *testing.T, c map[string]string, n int) *goja.Runtime {
	t.Helper()
	v := base(t, c)
	v.Set("__ORIGIN", harnessOrigin)
	v.Set("__count", n)
	v.Set("__importScripts", func(path string) { runJS(t, v, path, source(t, "handoff.js")) })
	runJS(t, v, "importScripts.js", `globalThis.importScripts = function(path) { __importScripts(path) }`)
	runJS(t, v, "worker-env.js", swJS)
	runJS(t, v, "handoff.js", source(t, "handoff.js"))
	runJS(t, v, "sw.js", source(t, "sw.js"))
	return v
}
func page(t *testing.T, c map[string]string) *goja.Runtime {
	t.Helper()
	v := base(t, c)
	v.Set("__ORIGIN", harnessOrigin)
	runJS(t, v, "page-env.js", pageJS)
	runJS(t, v, "handoff.js", source(t, "handoff.js"))
	runJS(t, v, "index.js", source(t, "index.js"))
	return v
}
func js(t *testing.T, v *goja.Runtime, s string) goja.Value {
	t.Helper()
	x, e := v.RunString(s)
	if e != nil {
		t.Fatalf("JS %s: %v", s, e)
	}
	return x
}
func count(t *testing.T, v *goja.Runtime, s string) int { return int(js(t, v, s).ToInteger()) }
func drain(t *testing.T, v *goja.Runtime) {
	for i := 0; i < 200; i++ {
		if count(t, v, "timers.length") == 0 {
			return
		}
		js(t, v, "timers.shift()()")
	}
	t.Fatal("timers did not settle")
}
func tap(t *testing.T, v *goja.Runtime, target string) {
	js(t, v, `h.notificationclick({notification:{data:{url:`+target+`},close(){}},preventDefault(){},waitUntil(p){}})`)
}
func saved(t *testing.T, c map[string]string) handoffRecord {
	b, ok := c["/__tsapprove_notification_handoff__"]
	if !ok {
		t.Fatal("target not saved")
	}
	var r handoffRecord
	if e := json.Unmarshal([]byte(b), &r); e != nil {
		t.Fatal(e)
	}
	return r
}
func TestHarnessWarmStartTapMessagesPageToNavigate(t *testing.T) {
	c := map[string]string{}
	w := worker(t, c, 1)
	p := page(t, c)
	tap(t, w, fmt.Sprintf("%q", harnessOrigin+"/a/req-warm"))
	want := fmt.Sprintf(`{"type":"tsapprove-notification-click","url":%q}`, harnessOrigin+"/a/req-warm")
	if got := js(t, w, "JSON.stringify(posted[0])").String(); got != want {
		t.Fatalf("message %s want %s", got, want)
	}
	if count(t, w, "focused.length") != 1 {
		t.Fatal("client not focused")
	}
	saved(t, c)
	p.Set("message", js(t, w, "JSON.stringify(posted[0])").String())
	js(t, p, "handlers.message({data:JSON.parse(message)})")
	if count(t, p, "assigned.length") != 1 || js(t, p, "assigned[0]").String() != harnessOrigin+"/a/req-warm" {
		t.Fatal("warm page did not navigate exactly once")
	}
	if _, ok := c["/__tsapprove_notification_handoff__"]; ok {
		t.Fatal("record not consumed")
	}
	drain(t, p)
	if count(t, p, "assigned.length") != 1 {
		t.Fatal("duplicate navigation")
	}
}
func TestHarnessColdStartTapConsumesSavedTarget(t *testing.T) {
	c := map[string]string{}
	p := page(t, c)
	w := worker(t, c, 0)
	tap(t, w, fmt.Sprintf("%q", harnessOrigin+"/a/req-cold"))
	if count(t, w, "posted.length") != 0 || count(t, w, "opened.length") != 1 {
		t.Fatal("cold fallback not opened")
	}
	if js(t, w, "opened[0]").String() != harnessOrigin+"/a/req-cold" {
		t.Fatal("wrong openWindow target")
	}
	if saved(t, c).URL != harnessOrigin+"/a/req-cold" {
		t.Fatal("wrong saved target")
	}
	drain(t, p)
	if count(t, p, "assigned.length") != 1 || js(t, p, "assigned[0]").String() != harnessOrigin+"/a/req-cold" {
		t.Fatal("cold page did not consume target")
	}
	if _, ok := c["/__tsapprove_notification_handoff__"]; ok {
		t.Fatal("record not consumed")
	}
}
func TestHarnessWorkerRejectsForeignOrInvalidTapTargets(t *testing.T) {
	for _, tc := range []struct{ name, url string }{{"foreign", `"https://evil.example/a/req"`}, {"invalid", `"not a url %%%"`}, {"missing", "undefined"}} {
		t.Run(tc.name, func(t *testing.T) {
			c := map[string]string{}
			w := worker(t, c, 1)
			tap(t, w, tc.url)
			msg := js(t, w, "JSON.stringify(posted[0])").String()
			if !strings.Contains(msg, `"url":"`+harnessOrigin+`/"`) {
				t.Fatalf("unsafe fallback %s", msg)
			}
			if count(t, w, "opened.length") != 0 {
				t.Fatal("warm path opened window")
			}
		})
	}
}
func TestHarnessPageRejectsStaleOrForeignRecords(t *testing.T) {
	for _, tc := range []struct{ name, rec string }{{"stale", fmt.Sprintf(`{"url":%q,"at":0}`, harnessOrigin+"/a/old")}, {"foreign", fmt.Sprintf(`{"url":"https://evil.example/a/req","at":%d}`, 1750000000000)}} {
		t.Run(tc.name, func(t *testing.T) {
			c := map[string]string{"/__tsapprove_notification_handoff__": tc.rec}
			p := page(t, c)
			drain(t, p)
			if count(t, p, "assigned.length") != 0 {
				t.Fatal("invalid record navigated")
			}
			if _, ok := c["/__tsapprove_notification_handoff__"]; ok {
				t.Fatal("invalid record not cleared")
			}
		})
	}
}
func TestHarnessPageRejectsForeignMessage(t *testing.T) {
	p := page(t, map[string]string{})
	js(t, p, `handlers.message({data:{type:"navigate",url:"https://evil.example/a/req"}})`)
	drain(t, p)
	if count(t, p, "assigned.length") != 0 {
		t.Fatal("foreign message navigated")
	}
}
