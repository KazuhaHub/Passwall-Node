package main

import (
	"testing"

	agentcore "github.com/KazuhaHub/passwall-node/v4/internal/core"
)

// The stored configuration is checked on the core at start only when its files
// are intact. Without them the check is skipped, not failed: failing it would
// stop the agent, which is what has to fetch the data again. The supervisor
// refuses to run the configuration meanwhile.
func TestStoredConfigurationIsVerifiedOnlyWithItsSourceSets(t *testing.T) {
	directory := t.TempDir()
	asset := agentcore.NewSourceAsset([]byte("ranges"))
	config := []byte(`{"sourceIP":["ext:` + asset.Name + `:S0"]}`)
	if got, assets := storedConfiguration(config, directory); got != nil || assets != nil {
		t.Fatalf("a configuration without its file is verified: %s %v", got, assets)
	}
	if err := agentcore.WriteAssets(directory, []agentcore.Asset{asset}); err != nil {
		t.Fatal(err)
	}
	got, assets := storedConfiguration(config, directory)
	if string(got) != string(config) || len(assets) != 1 || assets[0].Name != asset.Name {
		t.Fatalf("verified = %s with %v", got, assets)
	}
	if got, assets := storedConfiguration([]byte(`{}`), directory); string(got) != `{}` || len(assets) != 0 {
		t.Fatalf("a plain configuration = %s with %v", got, assets)
	}
}
