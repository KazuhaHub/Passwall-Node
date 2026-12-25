package install

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	agentcore "github.com/KazuhaHub/passwall-node/v4/internal/core"
)

// An upgraded core is checked on the configuration the node runs, so it needs
// that configuration's files, exactly where its environment points.
func TestVerifyGivesTheCoreTheSourceSetsOfTheConfiguration(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the fake core is a shell script")
	}
	directory := t.TempDir()
	asset := agentcore.NewSourceAsset([]byte("ranges"))
	binary := filepath.Join(directory, "xray")
	script := "#!/bin/sh\nif [ \"$1\" = version ]; then echo 'Xray 26.6.27'; exit 0; fi\n" +
		"test -f \"$XRAY_LOCATION_ASSET/" + asset.Name + "\"\n"
	if err := os.WriteFile(binary, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	config := []byte(`{"sourceIP":["ext:` + asset.Name + `:S0"]}`)
	verifier := execVerifier{timeout: defaultCommandTimeout}
	if err := verifier.Verify(context.Background(), "xray", binary, "26.6.27", config, []agentcore.Asset{asset}); err != nil {
		t.Fatal(err)
	}
	if err := verifier.Verify(context.Background(), "xray", binary, "26.6.27", config, nil); err == nil {
		t.Fatal("a configuration whose file nobody has was verified")
	}
	left, err := os.ReadDir(directory)
	if err != nil || len(left) != 1 {
		t.Fatalf("verification left files behind: %v %v", left, err)
	}
}
