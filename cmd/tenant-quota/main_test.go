package main

import "testing"

func TestInvalidOperatorArgumentsFailBeforeDatabaseAccess(t *testing.T) {
	for _, args := range [][]string{
		nil, {"unknown"}, {"get", "--tenant-id", "invalid"}, {"get", "--tenant-id", "11111111-1111-4111-8111-111111111111", "extra"},
		{"set", "--tenant-id", "11111111-1111-4111-8111-111111111111", "--requests-per-minute", "60", "--burst", "2"},
		{"set", "--approved", "--operator-ref", "test-operator", "--expected-version", "0", "--tenant-id", "11111111-1111-4111-8111-111111111111", "--requests-per-minute", "0", "--burst", "2"},
		{"reset", "--approved", "--tenant-id", "11111111-1111-4111-8111-111111111111", "--operator-ref", "test-operator"},
	} {
		if e := run(args); e == nil {
			t.Fatal("invalid command succeeded")
		}
	}
}
