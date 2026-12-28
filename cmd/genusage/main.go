// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

// genusage writes the technique capability list that the shared heartbeat
// receiver validates usage reports against, as a JSON array of technique IDs
// (39 portal techniques + 8 WPA cracking methods). The receiver keeps its own
// copy at capabilities/nowifi-techniques.json in MikkoParkkola/telemetry;
// regenerate and re-commit there whenever a technique is added:
//
//	go run ./cmd/genusage > <telemetry>/capabilities/nowifi-techniques.json
package main

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/MikkoParkkola/nowifi/internal/crack"
	"github.com/MikkoParkkola/nowifi/internal/techniques"
)

func main() {
	ids := make([]string, 0, 47)
	for _, info := range techniques.BypassTechniqueInfos() {
		ids = append(ids, string(info.ID))
	}
	for _, m := range crack.Methods() {
		ids = append(ids, string(m))
	}
	out, err := json.MarshalIndent(ids, "", "  ")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Println(string(out))
}
