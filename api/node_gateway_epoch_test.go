package api

import (
	"testing"

	"github.com/c1ayooo/4zreark/models"
)

func TestNodeTaskEpochAllowed(t *testing.T) {
	cases := []struct {
		name   string
		task   *models.Task
		header string
		want   bool
	}{
		{"nil task", nil, "1", false},
		{"legacy task without epoch", &models.Task{RunEpoch: 0}, "", true},
		{"missing header", &models.Task{RunEpoch: 3}, "", false},
		{"non numeric", &models.Task{RunEpoch: 3}, "abc", false},
		{"older epoch", &models.Task{RunEpoch: 4}, "3", false},
		{"newer epoch", &models.Task{RunEpoch: 4}, "5", false},
		{"matching epoch", &models.Task{RunEpoch: 4}, "4", true},
		{"matching epoch with spaces", &models.Task{RunEpoch: 4}, " 4 ", true},
	}
	for _, c := range cases {
		if got := nodeTaskEpochAllowed(c.task, c.header); got != c.want {
			t.Errorf("%s: nodeTaskEpochAllowed=%v want %v", c.name, got, c.want)
		}
	}
}
