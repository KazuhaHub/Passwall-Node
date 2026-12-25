// Package install materializes exact, catalog-approved proxy-core binaries.
// It deliberately does not switch the running process; activation belongs to
// the lifecycle controller, after it has compiled and validated one snapshot.
package install

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/KazuhaHub/passwall-node/v4/corecatalog"
	agentcore "github.com/KazuhaHub/passwall-node/v4/internal/core"
)

const (
	defaultMaxArchiveBytes = 128 << 20
	defaultMaxBinaryBytes  = 256 << 20
	defaultCommandTimeout  = 20 * time.Second
	metadataName           = "install.json"
	maxCommandOutput       = 64 << 10
)

type Request struct {
	Engine               string
	Version              string
	AcceptRestricted     bool
	CurrentConfiguration []byte
	// Assets are the files CurrentConfiguration names (see agentcore.Asset).
	Assets []agentcore.Asset
}

type Installation struct {
	Engine       string
	Version      string
	BinaryPath   string
	MetadataPath string
	Release      corecatalog.Release
}

type Resolver func(engine, version string) (corecatalog.Release, error)

type BinaryVerifier interface {
	Verify(context.Context, string, string, string, []byte, []agentcore.Asset) error
}

type Options struct {
	RootDir string
	GOOS    string
	GOARCH  string
	// Libc is the host C library a Linux asset must match. Empty means detect
	// it with HostLibc when GOOS is the running OS.
	Libc            string
	HTTPClient      *http.Client
	Resolve         Resolver
	Verifier        BinaryVerifier
	MaxArchiveBytes int64
	MaxBinaryBytes  int64
	CommandTimeout  time.Duration
}

type Installer struct {
	rootDir         string
	goos            string
	goarch          string
	libc            string
	client          *http.Client
	resolve         Resolver
	verifier        BinaryVerifier
	maxArchiveBytes int64
	maxBinaryBytes  int64
}

// Record is the installation record Install writes beside every published core,
// as metadataName in its version directory. It is the only evidence of what the
// directory was installed from: the binary digest in it is the one a later
// start, and the doctor, compare the binary on disk against.
type Record struct {
	SchemaVersion int       `json:"schema_version"`
	Engine        string    `json:"engine"`
	Version       string    `json:"version"`
	SourceURL     string    `json:"source_url"`
	ArchiveSHA256 string    `json:"archive_sha256"`
	BinarySHA256  string    `json:"binary_sha256"`
	InstalledAt   time.Time `json:"installed_at"`
}

// VersionDir is the directory Install publishes engine's version into, under
// the installer root.
func VersionDir(rootDir, engine, version string) string {
	return filepath.Join(rootDir, engine, "versions", version)
}

// ReadRecord reads the installation record in a version directory. It reads
// and executes nothing else, so a read-only inspection can use it. A directory
// without a record returns an error that wraps os.ErrNotExist.
func ReadRecord(versionDir string) (Record, error) {
	var record Record
	if err := readJSON(filepath.Join(versionDir, metadataName), &record); err != nil {
		return Record{}, err
	}
	return record, nil
}

// Asset is the asset of release this record was installed from, for goos and
// goarch.
//
// IT MATCHES WHAT WAS RECORDED, NOT WHAT HostLibc PICKS TODAY: see
// verifyExisting. The libc variants of one target have different binary paths
// inside their archives, so a caller that located the binary through today's
// pick would look in the wrong place after the host's loaders changed.
func (r Record) Asset(release corecatalog.Release, goos, goarch string) (corecatalog.Asset, error) {
	mismatch := errors.New("existing core metadata does not match the audited release")
	if r.SchemaVersion != 1 || r.Engine != release.Engine || r.Version != release.Version || r.InstalledAt.IsZero() {
		return corecatalog.Asset{}, mismatch
	}
	for _, candidate := range release.Assets {
		if candidate.OS == goos && candidate.Arch == goarch &&
			candidate.URL == r.SourceURL && candidate.SHA256 == r.ArchiveSHA256 {
			return candidate, nil
		}
	}
	return corecatalog.Asset{}, mismatch
}

func New(options Options) (*Installer, error) {
	if !filepath.IsAbs(options.RootDir) {
		return nil, errors.New("core installation root must be absolute")
	}
	goos := strings.TrimSpace(options.GOOS)
	if goos == "" {
		goos = runtime.GOOS
	}
	goarch := strings.TrimSpace(options.GOARCH)
	if goarch == "" {
		goarch = runtime.GOARCH
	}
	libc := strings.TrimSpace(options.Libc)
	if libc == "" && goos == runtime.GOOS {
		libc = HostLibc(goos)
	}
	if options.Resolve == nil {
		options.Resolve = corecatalog.Resolve
	}
	if options.MaxArchiveBytes <= 0 {
		options.MaxArchiveBytes = defaultMaxArchiveBytes
	}
	if options.MaxBinaryBytes <= 0 {
		options.MaxBinaryBytes = defaultMaxBinaryBytes
	}
	if options.CommandTimeout <= 0 {
		options.CommandTimeout = defaultCommandTimeout
	}
	if options.HTTPClient == nil {
		options.HTTPClient = &http.Client{}
	}
	options.HTTPClient = secureHTTPClient(options.HTTPClient)
	if options.Verifier == nil {
		options.Verifier = execVerifier{timeout: options.CommandTimeout}
	}
	return &Installer{
		rootDir: options.RootDir, goos: goos, goarch: goarch, libc: libc,
		client: options.HTTPClient, resolve: options.Resolve, verifier: options.Verifier,
		maxArchiveBytes: options.MaxArchiveBytes, maxBinaryBytes: options.MaxBinaryBytes,
	}, nil
}

func (i *Installer) Install(ctx context.Context, request Request) (Installation, error) {
	if err := ctx.Err(); err != nil {
		return Installation{}, err
	}
	engine := strings.ToLower(strings.TrimSpace(request.Engine))
	if engine == "" || engine != request.Engine {
		return Installation{}, errors.New("core engine is required and must be canonical")
	}
	release, err := i.resolve(engine, request.Version)
	if err != nil {
		return Installation{}, fmt.Errorf("resolve core release: %w", err)
	}
	normalized, normalizeErr := corecatalog.NormalizeVersion(request.Version)
	if release.Engine != engine || normalizeErr != nil || release.Version != normalized || !release.Selectable {
		return Installation{}, errors.New("core catalog resolver returned a non-selectable or mismatched release")
	}
	if release.RequiresConfirmation && !request.AcceptRestricted {
		return Installation{}, fmt.Errorf("%s %s is restricted and requires explicit confirmation", engine, release.Version)
	}
	asset, err := i.AssetFor(release)
	if err != nil {
		return Installation{}, err
	}
	if err := validateAssetSource(release, asset); err != nil {
		return Installation{}, err
	}

	finalDir := VersionDir(i.rootDir, engine, release.Version)
	versionsDir := filepath.Dir(finalDir)
	if err := os.MkdirAll(versionsDir, 0o700); err != nil {
		return Installation{}, fmt.Errorf("create core versions directory: %w", err)
	}
	result := Installation{
		Engine: engine, Version: release.Version,
		BinaryPath: filepath.Join(finalDir, asset.Binary), MetadataPath: filepath.Join(finalDir, metadataName),
		Release: release,
	}
	if _, err := os.Stat(finalDir); err == nil {
		return i.verifyExisting(ctx, result, request)
	} else if !errors.Is(err, os.ErrNotExist) {
		return Installation{}, fmt.Errorf("inspect installed core: %w", err)
	}

	stagingDir, err := os.MkdirTemp(versionsDir, ".install-"+release.Version+"-")
	if err != nil {
		return Installation{}, fmt.Errorf("create core staging directory: %w", err)
	}
	defer os.RemoveAll(stagingDir)
	archivePath := filepath.Join(stagingDir, "release.archive")
	if err := i.download(ctx, asset.URL, asset.SHA256, archivePath); err != nil {
		return Installation{}, err
	}
	binaryPath := filepath.Join(stagingDir, asset.Binary)
	if err := os.MkdirAll(filepath.Dir(binaryPath), 0o700); err != nil {
		return Installation{}, fmt.Errorf("create staged core binary directory: %w", err)
	}
	binaryDigest, err := extractBinary(archivePath, asset.Archive, asset.Binary, binaryPath, i.maxBinaryBytes)
	if err != nil {
		return Installation{}, err
	}
	if err := i.verifier.Verify(ctx, engine, binaryPath, release.Version, request.CurrentConfiguration, request.Assets); err != nil {
		return Installation{}, fmt.Errorf("verify downloaded %s %s: %w", engine, release.Version, err)
	}
	if err := os.Remove(archivePath); err != nil {
		return Installation{}, fmt.Errorf("remove staged core archive: %w", err)
	}
	installed := Record{
		SchemaVersion: 1, Engine: engine, Version: release.Version, SourceURL: asset.URL,
		ArchiveSHA256: asset.SHA256, BinarySHA256: binaryDigest, InstalledAt: time.Now().UTC(),
	}
	if err := writeJSON(filepath.Join(stagingDir, metadataName), installed); err != nil {
		return Installation{}, err
	}
	if err := os.Rename(stagingDir, finalDir); err != nil {
		if _, statErr := os.Stat(finalDir); statErr == nil {
			if existing, verifyErr := i.verifyExisting(ctx, result, request); verifyErr == nil {
				return existing, nil
			}
		}
		return Installation{}, fmt.Errorf("publish installed core: %w", err)
	}
	if err := syncDirectory(versionsDir); err != nil {
		return Installation{}, fmt.Errorf("sync core versions directory: %w", err)
	}
	return result, nil
}

// SweepLeftovers removes the source set directories that an interrupted
// verification left beside a core. Call it before anything uses the installer.
func (i *Installer) SweepLeftovers() {
	versions := filepath.Join(i.rootDir, "*", "versions", "*")
	for _, pattern := range []string{versions, filepath.Join(versions, "*")} {
		leftovers, _ := filepath.Glob(filepath.Join(pattern, ".verify-assets-*"))
		for _, leftover := range leftovers {
			_ = os.RemoveAll(leftover)
		}
	}
}

// AssetFor is the asset of release this installer would install: the one for
// its OS, architecture and host C library.
func (i *Installer) AssetFor(release corecatalog.Release) (corecatalog.Asset, error) {
	return release.AssetFor(i.goos, i.goarch, i.libc)
}

// HostLibc names the C library the cores this process starts will be linked
// against: corecatalog.LibcMusl or corecatalog.LibcGlibc on Linux, empty on any
// other OS.
//
// THE DYNAMIC LOADER IS THE EVIDENCE, because it is what exec needs. A glibc
// binary names /lib64/ld-linux-x86-64.so.2 (or /lib/ld-linux-aarch64.so.1) as
// its interpreter, and on a host without that file exec fails with ENOENT before
// the core prints anything — which is how sing-box's plain Linux build failed in
// the Alpine image. A musl loader wins over a glibc one, since a glibc loader on
// a musl system is a compatibility shim (gcompat) rather than glibc. A host with
// neither loader, or NixOS, gets musl: the musl variants that the catalog lists
// are statically linked, so they need no loader at all. Detection only chooses
// what to download; an existing installation of another variant is kept (see
// verifyExisting).
func HostLibc(goos string) string {
	return detectLibc(goos, "/")
}

func detectLibc(goos, root string) string {
	if goos != "linux" {
		return ""
	}
	if matches, _ := filepath.Glob(filepath.Join(root, "lib", "ld-musl-*.so.1")); len(matches) > 0 {
		return corecatalog.LibcMusl
	}
	// NixOS ships /lib64/ld-linux-x86-64.so.2 as a stub that refuses to run
	// foreign dynamic binaries; the static musl build is the one that runs there.
	if _, err := os.Stat(filepath.Join(root, "etc", "NIXOS")); err == nil {
		return corecatalog.LibcMusl
	}
	for _, pattern := range []string{"lib64/ld-linux-*.so.2", "lib/ld-linux-*.so.*", "lib/*-linux-gnu/ld-linux-*.so.*"} {
		if matches, _ := filepath.Glob(filepath.Join(root, pattern)); len(matches) > 0 {
			return corecatalog.LibcGlibc
		}
	}
	return corecatalog.LibcMusl
}

// verifyExisting accepts an installed version directory and returns it with the
// binary path of the asset it was installed from.
//
// ANY LIBC VARIANT OF THE TARGET IS ACCEPTED, not only the one HostLibc picks
// today. The version directory is keyed by version alone, and detection reads
// the host's files, which can change under a running node: installing Debian's
// musl package adds a musl loader beside glibc. Holding the existing directory to
// today's pick would fail every start after that with a metadata mismatch, and
// Install never replaces a published directory. The recorded asset still has to
// be one this release lists for this OS and architecture, its binary still has
// to match the digest recorded at install time, and the verifier still has to
// execute it here — so a variant this host cannot run fails as before.
func (i *Installer) verifyExisting(ctx context.Context, installation Installation, request Request) (Installation, error) {
	installed, err := ReadRecord(filepath.Dir(installation.MetadataPath))
	if err != nil {
		return Installation{}, fmt.Errorf("verify existing core metadata: %w", err)
	}
	asset, err := installed.Asset(installation.Release, i.goos, i.goarch)
	if err != nil {
		return Installation{}, err
	}
	if err := validateAssetSource(installation.Release, asset); err != nil {
		return Installation{}, err
	}
	installation.BinaryPath = filepath.Join(filepath.Dir(installation.MetadataPath), asset.Binary)
	digest, err := digestRegularFile(installation.BinaryPath, i.maxBinaryBytes)
	if err != nil {
		return Installation{}, fmt.Errorf("verify existing core binary: %w", err)
	}
	if digest != installed.BinarySHA256 {
		return Installation{}, errors.New("existing core binary digest does not match its installation metadata")
	}
	if err := i.verifier.Verify(ctx, installation.Engine, installation.BinaryPath, installation.Version, request.CurrentConfiguration, request.Assets); err != nil {
		return Installation{}, fmt.Errorf("verify existing %s %s: %w", installation.Engine, installation.Version, err)
	}
	return installation, nil
}

func (i *Installer) download(ctx context.Context, sourceURL, wantDigest, target string) error {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, sourceURL, nil)
	if err != nil {
		return fmt.Errorf("build core download request: %w", err)
	}
	request.Header.Set("User-Agent", "Passwall-Node core installer")
	response, err := i.client.Do(request)
	if err != nil {
		return fmt.Errorf("download core archive: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("download core archive: unexpected HTTP status %d", response.StatusCode)
	}
	if response.ContentLength > i.maxArchiveBytes {
		return fmt.Errorf("download core archive: declared size exceeds %d bytes", i.maxArchiveBytes)
	}
	file, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("create staged core archive: %w", err)
	}
	hash := sha256.New()
	written, copyErr := io.Copy(io.MultiWriter(file, hash), io.LimitReader(response.Body, i.maxArchiveBytes+1))
	syncErr := file.Sync()
	closeErr := file.Close()
	if copyErr != nil {
		return fmt.Errorf("download core archive: %w", copyErr)
	}
	if written > i.maxArchiveBytes {
		return fmt.Errorf("download core archive: body exceeds %d bytes", i.maxArchiveBytes)
	}
	if syncErr != nil {
		return fmt.Errorf("sync staged core archive: %w", syncErr)
	}
	if closeErr != nil {
		return fmt.Errorf("close staged core archive: %w", closeErr)
	}
	gotDigest := hex.EncodeToString(hash.Sum(nil))
	if gotDigest != wantDigest {
		return fmt.Errorf("core archive SHA-256 mismatch: got %s", gotDigest)
	}
	return nil
}

func extractBinary(archivePath, archiveType, member, target string, maxBytes int64) (string, error) {
	switch archiveType {
	case "zip":
		return extractZIPBinary(archivePath, member, target, maxBytes)
	case "tar.gz":
		return extractTarGzBinary(archivePath, member, target, maxBytes)
	default:
		return "", fmt.Errorf("unsupported core archive type %q", archiveType)
	}
}

func extractZIPBinary(archivePath, member, target string, maxBytes int64) (string, error) {
	archive, err := zip.OpenReader(archivePath)
	if err != nil {
		return "", fmt.Errorf("open core archive: %w", err)
	}
	defer archive.Close()
	var selected *zip.File
	for _, entry := range archive.File {
		if entry.Name == member {
			selected = entry
			break
		}
	}
	if selected == nil {
		return "", fmt.Errorf("core archive does not contain %q", member)
	}
	if !selected.Mode().IsRegular() || selected.UncompressedSize64 > uint64(maxBytes) {
		return "", errors.New("core archive binary is not a bounded regular file")
	}
	source, err := selected.Open()
	if err != nil {
		return "", fmt.Errorf("open core archive binary: %w", err)
	}
	defer source.Close()
	return writeExtractedBinary(source, target, maxBytes)
}

func extractTarGzBinary(archivePath, member, target string, maxBytes int64) (string, error) {
	archive, err := os.Open(archivePath)
	if err != nil {
		return "", fmt.Errorf("open core archive: %w", err)
	}
	defer archive.Close()
	compressed, err := gzip.NewReader(archive)
	if err != nil {
		return "", fmt.Errorf("open compressed core archive: %w", err)
	}
	defer compressed.Close()
	reader := tar.NewReader(compressed)
	for {
		header, nextErr := reader.Next()
		if errors.Is(nextErr, io.EOF) {
			return "", fmt.Errorf("core archive does not contain %q", member)
		}
		if nextErr != nil {
			return "", fmt.Errorf("read core archive: %w", nextErr)
		}
		if header.Name != member {
			continue
		}
		if header.Typeflag != tar.TypeReg || header.Size < 0 || header.Size > maxBytes {
			return "", errors.New("core archive binary is not a bounded regular file")
		}
		return writeExtractedBinary(io.LimitReader(reader, header.Size), target, maxBytes)
	}
}

func writeExtractedBinary(source io.Reader, target string, maxBytes int64) (string, error) {
	targetFile, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o755)
	if err != nil {
		return "", fmt.Errorf("create staged core binary: %w", err)
	}
	hash := sha256.New()
	written, copyErr := io.Copy(io.MultiWriter(targetFile, hash), io.LimitReader(source, maxBytes+1))
	syncErr := targetFile.Sync()
	closeErr := targetFile.Close()
	if copyErr != nil {
		return "", fmt.Errorf("extract core binary: %w", copyErr)
	}
	if written > maxBytes {
		return "", fmt.Errorf("core binary exceeds %d bytes", maxBytes)
	}
	if syncErr != nil {
		return "", fmt.Errorf("sync staged core binary: %w", syncErr)
	}
	if closeErr != nil {
		return "", fmt.Errorf("close staged core binary: %w", closeErr)
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

func writeJSON(path string, value any) error {
	encoded, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return fmt.Errorf("encode core installation metadata: %w", err)
	}
	encoded = append(encoded, '\n')
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("create core installation metadata: %w", err)
	}
	if _, err := file.Write(encoded); err != nil {
		_ = file.Close()
		return fmt.Errorf("write core installation metadata: %w", err)
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return fmt.Errorf("sync core installation metadata: %w", err)
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("close core installation metadata: %w", err)
	}
	return nil
}

func readJSON(path string, value any) error {
	content, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	decoder := json.NewDecoder(bytes.NewReader(content))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(value); err != nil {
		return err
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		if err == nil {
			return errors.New("trailing JSON value")
		}
		return err
	}
	return nil
}

func digestRegularFile(path string, maxBytes int64) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() || info.Size() > maxBytes {
		return "", errors.New("not a bounded regular file")
	}
	hash := sha256.New()
	if _, err := io.Copy(hash, io.LimitReader(file, maxBytes+1)); err != nil {
		return "", err
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

func validateAssetSource(release corecatalog.Release, asset corecatalog.Asset) error {
	if (asset.Archive != "zip" && asset.Archive != "tar.gz") || !validArchiveMember(asset.Binary) {
		return errors.New("core asset must name one safe binary path in a supported archive")
	}
	location, err := url.Parse(asset.URL)
	if err != nil {
		return errors.New("core asset is not an official matching release URL")
	}
	wantPrefix, knownEngine := officialDownloadPrefix(release.Engine, release.Version)
	assetName := strings.TrimPrefix(location.Path, wantPrefix)
	if location.Scheme != "https" || location.Host != "github.com" ||
		!knownEngine || !strings.HasPrefix(location.Path, wantPrefix) || assetName == "" || strings.Contains(assetName, "/") ||
		location.RawQuery != "" || location.Fragment != "" || location.User != nil {
		return errors.New("core asset is not an official matching release URL")
	}
	if asset.Archive == "zip" && !strings.HasSuffix(assetName, ".zip") ||
		asset.Archive == "tar.gz" && !strings.HasSuffix(assetName, ".tar.gz") {
		return errors.New("core asset URL suffix does not match its archive type")
	}
	digest, err := hex.DecodeString(asset.SHA256)
	if err != nil || len(digest) != sha256.Size || asset.SHA256 != strings.ToLower(asset.SHA256) {
		return errors.New("core asset has an invalid SHA-256")
	}
	return nil
}

func syncDirectory(path string) error {
	directory, err := os.Open(path)
	if err != nil {
		return err
	}
	defer directory.Close()
	if err := directory.Sync(); err != nil && runtime.GOOS != "windows" {
		return err
	}
	return nil
}

func secureHTTPClient(base *http.Client) *http.Client {
	client := *base
	previousCheck := client.CheckRedirect
	if client.Timeout <= 0 {
		client.Timeout = 5 * time.Minute
	}
	client.CheckRedirect = func(request *http.Request, via []*http.Request) error {
		if len(via) >= 10 {
			return errors.New("too many redirects")
		}
		host := strings.ToLower(request.URL.Hostname())
		if request.URL.Scheme != "https" || (host != "github.com" && !strings.HasSuffix(host, ".githubusercontent.com")) {
			return errors.New("core download redirected outside GitHub HTTPS")
		}
		if previousCheck != nil {
			return previousCheck(request, via)
		}
		return nil
	}
	return &client
}

type execVerifier struct{ timeout time.Duration }

func (v execVerifier) Verify(ctx context.Context, engine, binaryPath, wantVersion string, config []byte, assets []agentcore.Asset) error {
	versionCtx, cancel := context.WithTimeout(ctx, v.timeout)
	defer cancel()
	output, err := boundedCommand(versionCtx, binaryPath, "version")
	if err != nil {
		return fmt.Errorf("read core version: %w: %s", err, output)
	}
	if got := versionFromOutput(engine, output); got != wantVersion {
		return fmt.Errorf("core reported version %q, want %q", got, wantVersion)
	}
	if len(config) == 0 {
		return nil
	}
	configFile, err := os.CreateTemp(filepath.Dir(binaryPath), ".verify-config-*.json")
	if err != nil {
		return fmt.Errorf("create core verification config: %w", err)
	}
	configPath := configFile.Name()
	defer os.Remove(configPath)
	if err := configFile.Chmod(0o600); err != nil {
		_ = configFile.Close()
		return fmt.Errorf("secure core verification config: %w", err)
	}
	if _, err := configFile.Write(config); err != nil {
		_ = configFile.Close()
		return fmt.Errorf("write core verification config: %w", err)
	}
	if err := configFile.Close(); err != nil {
		return fmt.Errorf("close core verification config: %w", err)
	}
	checkCtx, checkCancel := context.WithTimeout(ctx, v.timeout)
	defer checkCancel()
	checkArgs, err := validationArgs(engine, configPath)
	if err != nil {
		return err
	}
	var environ []string
	if names := agentcore.ReferencedAssets(config); len(names) != 0 {
		assetDirectory, err := os.MkdirTemp(filepath.Dir(binaryPath), ".verify-assets-*")
		if err != nil {
			return fmt.Errorf("create core verification asset directory: %w", err)
		}
		defer os.RemoveAll(assetDirectory)
		if err := agentcore.WriteAssets(assetDirectory, assets); err != nil {
			return err
		}
		if err := agentcore.CheckAssets(assetDirectory, names); err != nil {
			return err
		}
		environ = agentcore.AssetEnvironment(os.Environ(), assetDirectory)
	}
	output, err = boundedCommandEnv(checkCtx, environ, binaryPath, checkArgs...)
	if err != nil {
		return fmt.Errorf("validate current core config: %w: %s", err, output)
	}
	return nil
}

func boundedCommand(ctx context.Context, path string, arguments ...string) (string, error) {
	return boundedCommandEnv(ctx, nil, path, arguments...)
}

// boundedCommandEnv is boundedCommand with an environment; nil inherits ours.
func boundedCommandEnv(ctx context.Context, environ []string, path string, arguments ...string) (string, error) {
	command := exec.CommandContext(ctx, path, arguments...)
	command.Env = environ
	buffer := &boundedBuffer{remaining: maxCommandOutput}
	command.Stdout = buffer
	command.Stderr = buffer
	err := command.Run()
	if ctx.Err() != nil {
		err = ctx.Err()
	}
	return strings.TrimSpace(buffer.String()), err
}

func versionFromOutput(engine, output string) string {
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(line)
		versionField := ""
		switch {
		case engine == "xray" && len(fields) >= 2 && fields[0] == "Xray":
			versionField = fields[1]
		case engine == "sing-box" && len(fields) >= 3 && fields[0] == "sing-box" && fields[1] == "version":
			versionField = fields[2]
		}
		if versionField != "" {
			version, err := corecatalog.NormalizeVersion(versionField)
			if err == nil {
				return version
			}
		}
	}
	return ""
}

func validationArgs(engine, configPath string) ([]string, error) {
	switch engine {
	case "xray":
		return []string{"run", "-test", "-config", configPath}, nil
	case "sing-box":
		return []string{"check", "-c", configPath}, nil
	default:
		return nil, fmt.Errorf("core engine %q is unsupported", engine)
	}
}

func validArchiveMember(member string) bool {
	return member != "" && !strings.Contains(member, "\\") && !path.IsAbs(member) &&
		path.Clean(member) == member && member != "." && member != ".." && !strings.HasPrefix(member, "../")
}

func officialDownloadPrefix(engine, version string) (string, bool) {
	switch engine {
	case "xray":
		return "/XTLS/Xray-core/releases/download/v" + version + "/", true
	case "sing-box":
		return "/SagerNet/sing-box/releases/download/v" + version + "/", true
	default:
		return "", false
	}
}

type boundedBuffer struct {
	buffer    bytes.Buffer
	remaining int
}

func (b *boundedBuffer) Write(content []byte) (int, error) {
	original := len(content)
	if len(content) > b.remaining {
		content = content[:b.remaining]
	}
	_, _ = b.buffer.Write(content)
	b.remaining -= len(content)
	return original, nil
}

func (b *boundedBuffer) String() string { return b.buffer.String() }
