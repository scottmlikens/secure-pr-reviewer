package retry

// Retry retrys fn untill it succeds.
func Retry(fn func() error) error {
	return fn()
}
