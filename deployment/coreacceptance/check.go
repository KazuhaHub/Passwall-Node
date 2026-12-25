package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
)

type testIdentity struct{ Package, Test string }

const module = "github.com/KazuhaHub/passwall-node/v4/internal/core/"

// Require the executable leaves, plus both parent tests and all three
// package pass events. A cached, missing, renamed or skipped gate cannot pass.
var requiredTests = []testIdentity{
	{module + "install", "TestOfficialXrayInstallIntegration"},
	{module + "install", "TestOfficialSingBoxInstallIntegration"},
	{module + "xray", "TestCompilerArtifactPassesPinnedXrayValidation"},
	{module + "xray", "TestCompilerArtifactPassesPinnedXrayValidation/26.6.27"},
	{module + "xray", "TestCompilerArtifactPassesPinnedXrayValidation/26.7.28"},
	{module + "xray", "TestCompilerArtifactPassesPinnedXrayValidation/26.9.9"},
	{module + "xray", "TestCompilerArtifactPassesPinnedXrayValidation/26.11.9"},
	{module + "xray", "TestCompilerPolicyArtifactPassesPinnedXrayValidation"},
	{module + "xray", "TestCompilerPolicyArtifactPassesPinnedXrayValidation/26.6.27"},
	{module + "xray", "TestCompilerPolicyArtifactPassesPinnedXrayValidation/26.7.28"},
	{module + "xray", "TestCompilerPolicyArtifactPassesPinnedXrayValidation/26.9.9"},
	{module + "xray", "TestCompilerPolicyArtifactPassesPinnedXrayValidation/26.11.9"},
	{module + "xray", "TestPolicyEnforcedByRealXray"},
	{module + "xray", "TestPolicyEnforcedByRealXray/26.6.27"},
	{module + "xray", "TestPolicyEnforcedByRealXray/26.7.28"},
	{module + "xray", "TestPolicyEnforcedByRealXray/26.9.9"},
	{module + "xray", "TestPolicyEnforcedByRealXray/26.11.9"},
	{module + "xray", "TestSourceCountriesEnforcedByRealXray"},
	{module + "xray", "TestSourceCountriesEnforcedByRealXray/26.6.27"},
	{module + "xray", "TestSourceCountriesEnforcedByRealXray/26.7.28"},
	{module + "xray", "TestSourceCountriesEnforcedByRealXray/26.9.9"},
	{module + "xray", "TestSourceCountriesEnforcedByRealXray/26.11.9"},
	{module + "xray", "TestRealXrayCountsUsageByDomainByIPAndThroughAnAllowRule"},
	{module + "xray", "TestRealXrayCountsUsageByDomainByIPAndThroughAnAllowRule/26.6.27"},
	{module + "xray", "TestRealXrayCountsUsageByDomainByIPAndThroughAnAllowRule/26.7.28"},
	{module + "xray", "TestRealXrayCountsUsageByDomainByIPAndThroughAnAllowRule/26.9.9"},
	{module + "xray", "TestRealXrayCountsUsageByDomainByIPAndThroughAnAllowRule/26.11.9"},
	{module + "xray", "TestRealXrayCountsAnExemptAccountsUsage"},
	{module + "xray", "TestRealXrayCountsAnExemptAccountsUsage/26.6.27"},
	{module + "xray", "TestRealXrayCountsAnExemptAccountsUsage/26.7.28"},
	{module + "xray", "TestRealXrayCountsAnExemptAccountsUsage/26.9.9"},
	{module + "xray", "TestRealXrayCountsAnExemptAccountsUsage/26.11.9"},
	{module + "xray", "TestRealXrayCountsBulkConnectionsWithNothingUnmatched"},
	{module + "xray", "TestRealXrayCountsBulkConnectionsWithNothingUnmatched/26.6.27"},
	{module + "singbox", "TestCompilerArtifactPassesPinnedSingBoxValidation"},
	{module + "singbox", "TestDaemonAPIWireCompatibilityWithPinnedSingBox"},
	{module + "singbox", "TestCompilerPolicyArtifactPassesPinnedSingBoxValidation"},
	{module + "singbox", "TestPolicyEnforcedByRealSingBox"},
	{module + "singbox", "TestSourceCountriesEnforcedByRealSingBox"},
	{module + "singbox", "TestRealityHandshakeMatrix"},
	{module + "singbox", "TestRealityHandshakeMatrix/xray-26.6.27"},
	{module + "singbox", "TestRealityHandshakeMatrix/mihomo-1.19.30"},
	{module + "singbox", "TestRealityHandshakeMatrix/sing-box-1.14.0"},
}

// imageTests is the evidence the image job must produce: the production
// installer downloading, extracting and EXECUTING both recommended official
// cores inside the shipped Alpine runtime. The host runner is glibc and proves
// nothing about musl; sing-box's plain Linux build passed every host test here
// while it could not start in the image.
var imageTests = []testIdentity{
	{module + "install", "TestOfficialXrayInstallIntegration"},
	{module + "install", "TestOfficialSingBoxInstallIntegration"},
}

// profiles names each fail-closed evidence set `check --profile` accepts.
var profiles = map[string][]testIdentity{
	"core":  requiredTests,
	"image": imageTests,
}

type testEvent struct {
	Action  string
	Package string
	Test    string
	Output  string
}

func checkResults(input io.Reader, required []testIdentity) error {
	decoder := json.NewDecoder(input)
	runs := make(map[testIdentity]int)
	passes := make(map[testIdentity]int)
	packages := make(map[string]int)
	for {
		var event testEvent
		err := decoder.Decode(&event)
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("invalid go test JSON: %w", err)
		}
		// go test -json may replay run/pass events from the result cache. The
		// workflow also uses -count=1; do not mistake a replay for execution.
		if event.Test == "" && strings.Contains(event.Output, "(cached)") {
			return errors.New("cached acceptance package result: " + event.Package)
		}
		identity := testIdentity{event.Package, event.Test}
		switch event.Action {
		case "skip", "fail", "build-fail":
			return fmt.Errorf("non-passing acceptance event %s: %s %s", event.Action, event.Package, event.Test)
		case "run":
			runs[identity]++
		case "pass":
			if event.Test == "" {
				packages[event.Package]++
			} else {
				if runs[identity] != 1 {
					return fmt.Errorf("test passed without exactly one preceding run: %s %s", event.Package, event.Test)
				}
				passes[identity]++
			}
		}
	}
	for _, identity := range required {
		if runs[identity] != 1 || passes[identity] != 1 {
			return fmt.Errorf("required real test did not run and pass exactly once: %s %s (run=%d pass=%d)", identity.Package, identity.Test, runs[identity], passes[identity])
		}
		if packages[identity.Package] != 1 {
			return errors.New("required acceptance package did not pass exactly once: " + identity.Package)
		}
	}
	return nil
}
