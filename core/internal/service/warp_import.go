package service

import (
	"errors"
	"net/http"
	"os"

	"github.com/armanlife/arman-vpn-client/core/internal/logx"
	"github.com/armanlife/arman-vpn-client/core/internal/securefile"
	"github.com/armanlife/arman-vpn-client/core/internal/warp"
)

// handleWarpImport imports a WARP MASQUE configuration from an Xray
// outbound, a v2rayN masque share link, or a usque config.json. Only the
// local app holds the local token; the configuration is parsed before the
// commit lock and never echoed in errors or logs.
func (s *dashboardServer) handleWarpImport(w http.ResponseWriter, r *http.Request) {
	if !s.d.hasLocalToken(r) {
		writeError(w, http.StatusForbidden, "only the local app can import a WARP configuration")
		return
	}
	var in struct {
		Data    string `json:"data"`
		Replace bool   `json:"replace"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if !warp.Available() {
		writeError(w, http.StatusConflict, "the WARP engine is not part of this build")
		return
	}
	identity, err := warp.ParseImported([]byte(in.Data))
	if err != nil {
		if errors.Is(err, warp.ErrImportTooLarge) {
			writeError(w, http.StatusRequestEntityTooLarge, err.Error())
			return
		}
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	d := s.d
	p := &d.warpProvision
	// Serialize with startWarp and ahead-of-time registration so the
	// identity file cannot be replaced while the engine is starting.
	p.running.Lock()
	defer p.running.Unlock()

	if !warp.Available() {
		writeError(w, http.StatusConflict, "the WARP engine is not part of this build")
		return
	}
	if d.IsOn() || warpActive.Load() || warpStarting.Load() {
		writeError(w, http.StatusConflict, "the VPN is connected or connecting; turn it off before importing WARP")
		return
	}
	if warp.HasImportedIdentity(warpDir) && !in.Replace {
		writeError(w, http.StatusConflict, "a WARP configuration is already imported; replace it to import another")
		return
	}

	path := warp.ImportedIdentityPath(warpDir)
	oldData, readErr := os.ReadFile(path)
	oldExists := readErr == nil
	if readErr != nil && !errors.Is(readErr, os.ErrNotExist) {
		writeError(w, http.StatusInternalServerError, "reading the previous imported WARP configuration failed")
		return
	}
	oldCfg := d.config()

	if err := warp.WriteImportedIdentity(warpDir, identity); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	rollback := func() {
		if oldExists {
			if err := securefile.WritePrivate(path, oldData); err != nil {
				logx.Warn("WARP: restoring the previous imported identity failed err=%s", logx.Err(err))
			}
		} else if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			logx.Warn("WARP: removing the failed imported identity failed err=%s", logx.Err(err))
		}
		if cur := d.config(); cur.Network != oldCfg.Network {
			if _, err := d.updateSettings(oldCfg, nil); err != nil {
				logx.Warn("WARP: restoring the previous network settings failed err=%s", logx.Err(err))
			}
		}
	}

	next := d.config()
	if identity.Endpoint != "" {
		next.Network.WarpEndpoint = identity.Endpoint
	}
	if identity.SNI != "" {
		next.Network.WarpSNI = identity.SNI
	}
	if identity.TransportSet() {
		next.Network.WarpTransport = identity.Transport
	}
	if err := next.Validate(); err != nil {
		rollback()
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if _, err := d.updateSettings(next, nil); err != nil {
		rollback()
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	// Stop an idle engine so the next start reads the imported identity.
	resetWarp(next.Network, "a WARP configuration was imported")
	logx.Info("WARP: imported a WARP configuration")
	writeJSON(w, http.StatusOK, map[string]bool{"imported": true})
}
