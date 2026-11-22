package tuic

import "context"

// Temporary opt-in observer for Naive CONNECT diagnostics. No credentials or data.
type relayTraceKey struct{}

func WithRelayTrace(ctx context.Context, trace func(stage, endpoint string, err error)) context.Context {
	return context.WithValue(ctx, relayTraceKey{}, trace)
}

func traceRelay(ctx context.Context, stage, endpoint string, err error) {
	if trace, ok := ctx.Value(relayTraceKey{}).(func(string, string, error)); ok {
		trace(stage, endpoint, err)
	}
}
