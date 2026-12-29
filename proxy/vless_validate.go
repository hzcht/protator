package proxy

import (
	"errors"
	"fmt"
	"strings"
)

// validateVLESSParams rejects combinations that can never dial. Doing this at
// extraction/persistence keeps impossible candidates out of the check queue
// and the failed pool instead of paying a full check budget for each one.
func validateVLESSParams(uuid, flow, pbk, sid, fp, security string, noTLS bool) error {
	if _, err := parseUUID(uuid); err != nil {
		return fmt.Errorf("VLESS UUID: %w", err)
	}
	if flow != "" && flow != vlessFlowVision {
		return fmt.Errorf("unsupported VLESS flow %q", flow)
	}
	if flow == vlessFlowVision && noTLS {
		return errors.New("VLESS Vision requires TLS 1.3 or REALITY")
	}
	if security == "reality" && pbk == "" {
		return errors.New("VLESS REALITY requires a pbk")
	}
	if security == "none" && pbk != "" {
		return errors.New("VLESS security=none conflicts with REALITY pbk")
	}
	if security == "tls" && pbk != "" {
		return errors.New("VLESS security=tls conflicts with REALITY pbk")
	}
	if pbk != "" {
		if _, err := decodeREALITYPublicKey(pbk); err != nil {
			return err
		}
	}
	if sid != "" {
		if pbk == "" {
			return errors.New("VLESS sid requires a REALITY pbk")
		}
		if _, err := decodeREALITYShortID(sid); err != nil {
			return err
		}
	}
	if fp != "" && !validVLESSSFP(fp) {
		return fmt.Errorf("unsupported VLESS fingerprint %q", fp)
	}
	return nil
}

func validVLESSSFP(fp string) bool {
	switch strings.ToLower(strings.TrimSpace(fp)) {
	case "", "chrome", "firefox", "safari", "edge", "ios", "android", "360", "qq", "random", "randomized":
		return true
	default:
		return false
	}
}
