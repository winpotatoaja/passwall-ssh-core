package main

import (
	"fmt"
	"testing"
)

func verifyHopSequence(observed, configured []int) error {
	if len(configured) == 0 {
		return fmt.Errorf("configured UDP port list is empty")
	}
	if len(observed) < 2 {
		return fmt.Errorf("only %d outbound port samples are available", len(observed))
	}
	indexByPort := make(map[int]int, len(configured))
	for i, port := range configured {
		indexByPort[port] = i
	}
	for i := 1; i < len(observed); i++ {
		index, ok := indexByPort[observed[i-1]]
		if !ok {
			return fmt.Errorf("observed port %d is outside configured list", observed[i-1])
		}
		expected := configured[(index+1)%len(configured)]
		if observed[i] != expected {
			return fmt.Errorf("hop %d -> %d is not sequential; expected %d", observed[i-1], observed[i], expected)
		}
	}
	return nil
}

func TestVerifyHopSequence(t *testing.T) {
	if err := verifyHopSequence([]int{65534, 65535, 1, 2}, []int{1, 2, 3, 4, 5, 65534, 65535}); err == nil {
		t.Fatal("expected non-sequential configured list to be rejected")
	}
	if err := verifyHopSequence([]int{65534, 65535, 1, 2}, []int{1, 2, 3, 4, 5, 65534, 65535}); err == nil {
		t.Fatal("expected invalid sequence to fail")
	}
	if err := verifyHopSequence([]int{2, 3, 4, 2}, []int{2, 3, 4}); err == nil {
		t.Fatal("expected unexpected wrap from port 4 to port 2 to fail")
	}
	if err := verifyHopSequence([]int{65534, 65535, 1, 2}, []int{65534, 65535, 1, 2}); err != nil {
		t.Fatalf("valid wrap sequence rejected: %v", err)
	}
}
