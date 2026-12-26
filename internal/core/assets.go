package core

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

// Asset is a data file a configuration needs beside it. Its name carries the
// hash of its content, so the configuration that names it (and therefore the
// artifact digest) changes exactly when the data does, and a file on disk can
// be told intact from its name alone. Today the only assets are Xray's source
// sets, referenced as "ext:<name>:<set>".
type Asset struct {
	Name string
	Data []byte
}

const assetHashLength = 32

var (
	assetName      = regexp.MustCompile(`^psp-source-[0-9a-f]{32}\.dat$`)
	assetReference = regexp.MustCompile(`"ext:(psp-source-[0-9a-f]{32}\.dat):`)
)

// NewSourceAsset names data after its content.
func NewSourceAsset(data []byte) Asset {
	sum := sha256.Sum256(data)
	return Asset{Name: "psp-source-" + hex.EncodeToString(sum[:])[:assetHashLength] + ".dat", Data: data}
}

// IsAssetName reports whether name is one of our own asset files. Nothing else
// in an asset directory is ever written or removed.
func IsAssetName(name string) bool { return assetName.MatchString(name) }

func assetMatches(name string, data []byte) bool { return NewSourceAsset(data).Name == name }

// ReferencedAssets is every asset a configuration names, sorted. It is read
// from the bytes, not from whoever produced them: a configuration restarted
// from disk or handed to a core installer has to find the same files.
func ReferencedAssets(config []byte) []string {
	var names []string
	for _, match := range assetReference.FindAllSubmatch(config, -1) {
		names = append(names, string(match[1]))
	}
	slices.Sort(names)
	return slices.Compact(names)
}

// CheckAssets fails unless every named file is in directory, is a regular file
// and holds the content its name says. A core is never started past a failure:
// without the file its rule cannot exist.
func CheckAssets(directory string, names []string) error {
	_, err := LoadAssets(directory, names)
	return err
}

// LoadAssets reads the named files, verifying each as CheckAssets does.
func LoadAssets(directory string, names []string) ([]Asset, error) {
	assets := make([]Asset, 0, len(names))
	for _, name := range names {
		asset, err := loadAsset(directory, name)
		if err != nil {
			return nil, fmt.Errorf("source set file %s: %w", name, err)
		}
		assets = append(assets, asset)
	}
	return assets, nil
}

func loadAsset(directory, name string) (Asset, error) {
	if !IsAssetName(name) {
		return Asset{}, errors.New("not a source set file name")
	}
	path := filepath.Join(directory, name)
	info, err := os.Lstat(path)
	if err != nil {
		return Asset{}, err
	}
	if !info.Mode().IsRegular() {
		return Asset{}, errors.New("not a regular file")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return Asset{}, err
	}
	if !assetMatches(name, data) {
		return Asset{}, errors.New("content does not match the name")
	}
	return Asset{Name: name, Data: data}, nil
}

// WriteAssets puts every asset into directory, atomically and privately. A
// file that is already intact is left alone; a missing or damaged one is
// replaced.
func WriteAssets(directory string, assets []Asset) error {
	if len(assets) == 0 {
		return nil
	}
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return fmt.Errorf("create asset directory: %w", err)
	}
	for _, asset := range assets {
		if !IsAssetName(asset.Name) || !assetMatches(asset.Name, asset.Data) {
			return fmt.Errorf("asset %q does not match its content", asset.Name)
		}
		if _, err := loadAsset(directory, asset.Name); err == nil {
			continue
		}
		if err := writeAsset(directory, asset); err != nil {
			return fmt.Errorf("write source set file %s: %w", asset.Name, err)
		}
	}
	return nil
}

func writeAsset(directory string, asset Asset) error {
	file, err := os.CreateTemp(directory, ".asset-*")
	if err != nil {
		return err
	}
	defer func() {
		_ = file.Close()
		_ = os.Remove(file.Name())
	}()
	if err := file.Chmod(0o600); err != nil {
		return err
	}
	if _, err := file.Write(asset.Data); err != nil {
		return err
	}
	if err := file.Sync(); err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if err := os.Rename(file.Name(), filepath.Join(directory, asset.Name)); err != nil {
		return err
	}
	// The configuration naming this file is made durable after it; a platform
	// that cannot sync a directory still has the atomic rename.
	if handle, err := os.Open(directory); err == nil {
		_ = handle.Sync()
		_ = handle.Close()
	}
	return nil
}

// PruneAssets removes the asset files that none of configs references. Files
// that are not named like ours are left alone. It is best effort: a file that
// stays costs disk and nothing else.
func PruneAssets(directory string, configs ...[]byte) {
	keep := map[string]bool{}
	for _, config := range configs {
		for _, name := range ReferencedAssets(config) {
			keep[name] = true
		}
	}
	entries, err := os.ReadDir(directory)
	if err != nil {
		return
	}
	for _, entry := range entries {
		if name := entry.Name(); IsAssetName(name) && !keep[name] {
			_ = os.Remove(filepath.Join(directory, name))
		}
	}
}

// assetRehashInterval is how often AssetKeeper reads a file whose size and time
// have not changed.
const assetRehashInterval = time.Hour

// AssetKeeper restores files that were lost or damaged under a running core,
// cheaply enough to be asked on every convergence: a stat, and the content only
// when the stat changed or the last reading is assetRehashInterval old.
type AssetKeeper struct {
	// Now is the clock; nil means time.Now.
	Now  func() time.Time
	mu   sync.Mutex
	seen map[string]assetStamp
}

type assetStamp struct {
	size     int64
	modified time.Time
	read     time.Time
}

// Keep makes every asset present and intact in directory.
func (k *AssetKeeper) Keep(directory string, assets []Asset) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	now := time.Now
	if k.Now != nil {
		now = k.Now
	}
	for _, asset := range assets {
		path := filepath.Join(directory, asset.Name)
		if stamp, known := k.seen[path]; known && now().Sub(stamp.read) < assetRehashInterval {
			info, err := os.Lstat(path)
			if err == nil && info.Mode().IsRegular() && info.Size() == stamp.size && info.ModTime().Equal(stamp.modified) {
				continue
			}
		}
		delete(k.seen, path)
		// This reads the file and rewrites it if it is not what it should be.
		if err := WriteAssets(directory, []Asset{asset}); err != nil {
			return err
		}
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		if k.seen == nil {
			k.seen = map[string]assetStamp{}
		}
		k.seen[path] = assetStamp{size: info.Size(), modified: info.ModTime(), read: now()}
	}
	return nil
}

// xrayAssetVariables are the two names Xray reads its asset directory from. The
// dotted one WINS when both are set, so it has to be removed, not only
// shadowed.
var xrayAssetVariables = []string{"xray.location.asset", "XRAY_LOCATION_ASSET"}

// AssetEnvironment is environ with Xray's asset directory set to directory.
// Use it only for a configuration that references assets: without the variable
// Xray looks beside its executable, where an operator's own geo files may be.
func AssetEnvironment(environ []string, directory string) []string {
	out := make([]string, 0, len(environ)+1)
	for _, entry := range environ {
		name, _, _ := strings.Cut(entry, "=")
		if !slices.ContainsFunc(xrayAssetVariables, func(v string) bool { return strings.EqualFold(v, name) }) {
			out = append(out, entry)
		}
	}
	return append(out, "XRAY_LOCATION_ASSET="+directory)
}
