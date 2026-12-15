package acroform

import "context"

type targetKey struct{}

// WithTarget identifies the existing field for a single signing request.
// Keep the selection local to the request, including any signing retries.
func WithTarget(ctx context.Context, name string) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, targetKey{}, name)
}

// Target returns the requested field or "" for a new field.
func Target(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	name, _ := ctx.Value(targetKey{}).(string)
	return name
}
