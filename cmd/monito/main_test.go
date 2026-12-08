package main

import (
	"testing"
	"time"
)

func TestResolveHistoryDays(t *testing.T) {
	days, err := resolveHistoryDays(30, 0, true)
	if err != nil || days != 30 {
		t.Fatalf("resolveHistoryDays(30, 0, true) = (%d, %v)", days, err)
	}

	sixMonths, err := resolveHistoryDays(7, 6, false)
	if err != nil || sixMonths < 180 || sixMonths > 186 {
		t.Fatalf("resolveHistoryDays(7, 6, false) = (%d, %v)", sixMonths, err)
	}

	if _, err := resolveHistoryDays(30, 6, true); err == nil {
		t.Fatal("expected error when both --days and --months are set")
	}
	if _, err := resolveHistoryDays(0, 0, true); err == nil {
		t.Fatal("expected error for --days 0")
	}
	if _, err := resolveHistoryDays(7, 13, false); err == nil {
		t.Fatal("expected error for --months 13")
	}
}

func TestMonthsToDays(t *testing.T) {
	ref := time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)
	got := monthsToDays(ref, 6)
	// 2026-06-08 through 2026-12-08 inclusive is 184 days.
	if got != 184 {
		t.Fatalf("monthsToDays(2026-12-08, 6) = %d, want 184", got)
	}
}
