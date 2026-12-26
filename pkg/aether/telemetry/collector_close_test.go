package telemetry

import (
	"sync"
	"testing"
)

// Connections may still report while the server shuts the collector down.
func TestCollectorCloseWhileRecording(t *testing.T) {
	for i := 0; i < 200; i++ {
		c := &Collector{ch: make(chan writeItem, 4)}
		go func() {
			for range c.ch {
			}
		}()
		var wg sync.WaitGroup
		start := make(chan struct{})
		for w := 0; w < 8; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				for n := 0; n < 200; n++ {
					c.enqueue(writeItem{})
				}
			}()
		}
		close(start)
		c.Close()
		wg.Wait()
	}
}
