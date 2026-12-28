// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package crack

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// ResumeJob preserves a verified offline-audit input, never a password.
type ResumeJob struct {
	SSID        string    `json:"ssid"`
	BSSID       string    `json:"bssid"`
	CaptureFile string    `json:"capture_file"`
	UpdatedAt   time.Time `json:"updated_at"`
}

func resumePath() string { return filepath.Join(captureDir(), "resume.json") }

func saveResumeJob(target WifiTarget, result *Result) {
	if result == nil || !result.Success || result.CaptureFile == "" {
		return
	}
	if info, err := os.Stat(result.CaptureFile); err != nil || info.Size() == 0 {
		return
	}
	jobs, _ := resumeJobs()
	job := ResumeJob{SSID: target.SSID, BSSID: target.BSSID, CaptureFile: result.CaptureFile, UpdatedAt: time.Now()}
	kept := []ResumeJob{job}
	for _, existing := range jobs {
		if existing.CaptureFile != job.CaptureFile {
			kept = append(kept, existing)
		}
	}
	if len(kept) > 32 {
		kept = kept[:32]
	}
	data, err := json.MarshalIndent(kept, "", "  ")
	if err != nil {
		return
	}
	_ = os.MkdirAll(captureDir(), 0o700)
	_ = os.WriteFile(resumePath(), data, 0o600)
}

func resumeJobs() ([]ResumeJob, error) {
	data, err := os.ReadFile(resumePath())
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var jobs []ResumeJob
	if err := json.Unmarshal(data, &jobs); err != nil {
		return nil, err
	}
	return jobs, nil
}

// LatestResumeFile returns a preserved offline hash for the exact selected
// SSID. A corrupt or deleted capture is treated as unavailable.
func LatestResumeFile(ssid string) string {
	jobs, err := resumeJobs()
	if err != nil {
		return ""
	}
	for _, job := range jobs {
		if !strings.EqualFold(job.SSID, ssid) {
			continue
		}
		if info, err := os.Stat(job.CaptureFile); err == nil && info.Size() > 0 {
			return job.CaptureFile
		}
	}
	return ""
}
