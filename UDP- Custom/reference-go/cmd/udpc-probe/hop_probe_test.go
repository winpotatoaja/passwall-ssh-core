package main

import "testing"

func TestVerifyHopSequence(t *testing.T) {
	configured := []int{65534, 65535, 1, 2}
	if err := verifyHopSequence([]int{65534, 65535, 1, 2}, configured); err != nil {
		t.Fatalf("valid sequence with wrap rejected: %v", err)
	}
	if err := verifyHopSequence([]int{65534, 1, 65535}, configured); err == nil {
		t.Fatal("out-of-order hop sequence was accepted")
	}
	if err := verifyHopSequence([]int{65534}, configured); err == nil {
		t.Fatal("single sample should not verify a sequence")
	}
	if err := verifyHopSequence([]int{1, 2}, nil); err == nil {
		t.Fatal("empty configured port list should fail")
	}
}
