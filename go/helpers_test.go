// Small pointer helpers for building tool params in tests.
package main

// int64Ptr returns a pointer to v (params take optional numeric fields).
func int64Ptr(v int64) *int64 { return &v }

// boolPtr returns a pointer to v (tri-state boolean params).
func boolPtr(v bool) *bool { return &v }
