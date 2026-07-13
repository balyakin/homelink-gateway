package router

// NewToClientQueue creates the one bounded outbound queue for a session generation.
func NewToClientQueue(capacity int) chan []byte {
	return make(chan []byte, capacity)
}
