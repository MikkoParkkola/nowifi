// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package bypass

import (
	"fmt"

	"github.com/MikkoParkkola/nowifi/internal/portal"
)

func tryAutoPortalLogin(config *Config) Result {
	if config == nil || config.PortalURL == "" {
		return Result{
			Method:  AutoPortalLogin,
			Success: false,
			Details: "No captive portal URL configured.",
		}
	}

	result, err := portal.AutoLoginWithOptions(config.PortalURL, portal.Options{
		AutoAcceptTerms: config.AutoAcceptTerms,
		AutoRegister:    config.AutoRegister,
	})
	if err != nil {
		return Result{
			Method:  AutoPortalLogin,
			Success: false,
			Details: fmt.Sprintf("Automatic portal completion failed: %v", err),
		}
	}
	return Result{
		Method:  AutoPortalLogin,
		Success: result.Success,
		Details: result.Details,
	}
}
