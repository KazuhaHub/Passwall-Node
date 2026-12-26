package core

import (
	"os"
	"path/filepath"
	"reflect"
	goruntime "runtime"
	"slices"
	"testing"
	"time"
)

func TestAssetNameIsItsContent(t *testing.T) {
	a, b := NewSourceAsset([]byte("one")), NewSourceAsset([]byte("two"))
	if a.Name == b.Name || !IsAssetName(a.Name) || !assetMatches(a.Name, a.Data) || assetMatches(a.Name, b.Data) {
		t.Fatalf("asset names = %q, %q", a.Name, b.Name)
	}
	for _, name := range []string{"geoip.dat", "psp-source-.dat", "../" + a.Name, a.Name + ".bak"} {
		if IsAssetName(name) {
			t.Errorf("%q is taken for an asset of ours", name)
		}
	}
}

func TestReferencedAssetsAreReadFromTheConfigItself(t *testing.T) {
	a, b := NewSourceAsset([]byte("one")), NewSourceAsset([]byte("two"))
	config := []byte(`{"sourceIP":["ext:` + a.Name + `:S0"],"x":["ext:` + b.Name + `:!S0","ext:` + a.Name + `:S1"],"y":"ext:geoip.dat:cn"}`)
	want := []string{a.Name, b.Name}
	slices.Sort(want)
	if got := ReferencedAssets(config); !reflect.DeepEqual(got, want) {
		t.Fatalf("referenced = %v, want %v", got, want)
	}
	if got := ReferencedAssets([]byte(`{}`)); got != nil {
		t.Fatalf("referenced = %v, want none", got)
	}
}

func TestWriteAssetsRestoresAMissingOrCorruptedFile(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "assets")
	asset := NewSourceAsset([]byte("ranges"))
	names := []string{asset.Name}
	if err := CheckAssets(dir, names); err == nil {
		t.Fatal("a missing file passed the check")
	}
	if err := WriteAssets(dir, []Asset{asset}); err != nil {
		t.Fatal(err)
	}
	if err := CheckAssets(dir, names); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, asset.Name)
	if goruntime.GOOS != "windows" {
		for p, want := range map[string]os.FileMode{dir: 0o700, path: 0o600} {
			info, err := os.Stat(p)
			if err != nil || info.Mode().Perm() != want {
				t.Fatalf("%s mode = %v (%v), want %v", p, info.Mode().Perm(), err, want)
			}
		}
	}
	if err := os.WriteFile(path, []byte("tampered"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := CheckAssets(dir, names); err == nil {
		t.Fatal("a corrupted file passed the check")
	}
	if _, err := LoadAssets(dir, names); err == nil {
		t.Fatal("a corrupted file was loaded")
	}
	if err := WriteAssets(dir, []Asset{asset}); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadAssets(dir, names)
	if err != nil || len(loaded) != 1 || string(loaded[0].Data) != "ranges" {
		t.Fatalf("loaded = %v, %v", loaded, err)
	}
}

func TestWriteAssetsRefusesDataThatIsNotItsName(t *testing.T) {
	asset := NewSourceAsset([]byte("ranges"))
	asset.Data = []byte("other")
	if err := WriteAssets(t.TempDir(), []Asset{asset}); err == nil {
		t.Fatal("wrote an asset whose data does not hash to its name")
	}
}

func TestPruneAssetsKeepsWhatAConfigReferencesAndFilesThatAreNotOurs(t *testing.T) {
	dir := t.TempDir()
	keep, drop := NewSourceAsset([]byte("keep")), NewSourceAsset([]byte("drop"))
	if err := WriteAssets(dir, []Asset{keep, drop}); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(dir, "geoip.dat")
	if err := os.WriteFile(other, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	PruneAssets(dir, []byte(`"ext:`+keep.Name+`:S0"`), nil)
	if err := CheckAssets(dir, []string{keep.Name}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, drop.Name)); !os.IsNotExist(err) {
		t.Fatalf("unreferenced asset kept: %v", err)
	}
	if _, err := os.Stat(other); err != nil {
		t.Fatalf("a file that is not ours was removed: %v", err)
	}
}

func TestAssetEnvironmentReplacesEverySpellingOfXraysAssetLocation(t *testing.T) {
	got := AssetEnvironment([]string{"PATH=/bin", "xray.location.asset=/a", "XRAY_LOCATION_ASSET=/b"}, "/mine")
	want := []string{"PATH=/bin", "XRAY_LOCATION_ASSET=/mine"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("environment = %v, want %v", got, want)
	}
}

// The routine check reads only the file's size and time; the content is hashed
// when those change and otherwise once in a while.
func TestAssetKeeperHashesOnlyWhenTheFileChangedOrIsDue(t *testing.T) {
	dir := t.TempDir()
	asset := NewSourceAsset([]byte("ranges"))
	now := time.Unix(1000, 0)
	keeper := &AssetKeeper{Now: func() time.Time { return now }}
	keep := func() {
		t.Helper()
		if err := keeper.Keep(dir, []Asset{asset}); err != nil {
			t.Fatal(err)
		}
	}
	keep()
	path := filepath.Join(dir, asset.Name)
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	// Same size, same time: only a hash can tell.
	if err := os.WriteFile(path, []byte("rangez"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, info.ModTime(), info.ModTime()); err != nil {
		t.Fatal(err)
	}
	keep()
	if err := CheckAssets(dir, []string{asset.Name}); err == nil {
		t.Fatal("the content was read although nothing about the file changed")
	}
	now = now.Add(assetRehashInterval)
	keep()
	if err := CheckAssets(dir, []string{asset.Name}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("short"), 0o600); err != nil {
		t.Fatal(err)
	}
	keep()
	if err := CheckAssets(dir, []string{asset.Name}); err != nil {
		t.Fatal(err)
	}
}
