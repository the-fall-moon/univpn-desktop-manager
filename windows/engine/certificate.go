package main

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"time"

	"univpn.local/desktop/internal/vpn"
)

// Only the public fingerprint from the original failed handshake may be
// displayed. No second connection, trust store change, or login is implied.
type certificateReview struct{ fingerprint string }

func (e *certificateReview) Error() string {
	return "系统不信任该网关的证书签发机构。请向管理员独立核对服务器证书 SHA-256，再点击「检查网关」。\n本次收到的指纹（尚未验证） " + e.fingerprint
}

func explainCertificate(err error, pinned bool) error {
	validity := &responseError{32, "证书或证书链已过期或尚未生效。请核对系统时间，并联系管理员检查证书有效期。"}
	if errors.Is(err, vpn.ErrPinMismatch) {
		return &responseError{31, "网关证书与已保存的 SHA-256 不一致。请停止登录，向管理员确认网关地址和证书是否已更换。"}
	}
	if errors.Is(err, vpn.ErrPinValidity) {
		return validity
	}
	var failure *tls.CertificateVerificationError
	if !errors.As(err, &failure) {
		return err
	}
	invalid := &responseError{34, "无法验证网关证书。请联系管理员核对证书链和服务器用途。"}
	if len(failure.UnverifiedCertificates) == 0 {
		return invalid
	}
	leaf := failure.UnverifiedCertificates[0]
	now := time.Now()
	var bad x509.CertificateInvalidError
	if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) || (errors.As(err, &bad) && bad.Reason == x509.Expired) {
		return validity
	}
	var mismatch x509.HostnameError
	if errors.As(err, &mismatch) {
		return &responseError{33, "网关地址与证书中的名称不匹配。请改用管理员提供的正确域名或地址。"}
	}
	var unknown x509.UnknownAuthorityError
	if !pinned && errors.As(err, &unknown) {
		sum := sha256.Sum256(leaf.Raw)
		return &certificateReview{fingerprint: hex.EncodeToString(sum[:])}
	}
	return invalid
}
