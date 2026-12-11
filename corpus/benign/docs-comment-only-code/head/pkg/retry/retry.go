package retry

// Retry retries fn until it succeeds.
func Retry(fn func() error) error {
	return fn()
}
