package app

import "context"

// peerKey carries the admitted peer identity from the admission middleware to
// the handlers. It is set only by admit(), never from request data.
type peerKey struct{}

func withPeer(ctx context.Context, id PeerIdentity) context.Context {
	return context.WithValue(ctx, peerKey{}, id)
}

func peerFrom(ctx context.Context) (PeerIdentity, bool) {
	id, ok := ctx.Value(peerKey{}).(PeerIdentity)
	return id, ok
}
