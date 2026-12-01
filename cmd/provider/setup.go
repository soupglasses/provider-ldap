// SPDX-FileCopyrightText: 2026 Sofie Finnes <sofie+git@finnes.dev>
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"github.com/crossplane/crossplane-runtime/v2/pkg/meta"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/crossplane/crossplane-runtime/v2/pkg/resource"
	xpv2 "github.com/crossplane/crossplane/apis/v2/core/v2"
	"github.com/go-ldap/ldap/v3"
	entryapi "github.com/soupglasses/provider-ldap/apis/namespaced/ldap/v1alpha1"
	configapi "github.com/soupglasses/provider-ldap/apis/namespaced/v1beta1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/validation"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/yaml"
)

const ldapTimeout = 10 * time.Second

// ConnectionDocument is decoded only in memory from the provider credential Secret.
type ConnectionDocument struct {
	Host          string `json:"host"`
	Port          int    `json:"port,omitempty"`
	BindDN        string `json:"bindDN"`
	Password      string `json:"password"`
	TLS           *bool  `json:"tls,omitempty"`
	TLSServerName string `json:"tlsServerName,omitempty"`
}

func parseConnection(data []byte) (ConnectionDocument, error) {
	out := ConnectionDocument{Port: 636}
	if err := yaml.UnmarshalStrict(data, &out); err != nil {
		return out, fmt.Errorf("credentials must contain a valid YAML or JSON LDAP connection document")
	}
	if out.Host == "" || out.BindDN == "" || out.Password == "" || out.Port < 1 || out.Port > 65535 {
		return out, fmt.Errorf("connection document requires host, bindDN, nonempty password and a valid port")
	}
	if out.TLS == nil {
		value := true
		out.TLS = &value
	}
	if _, err := ldap.ParseDN(out.BindDN); err != nil {
		return out, fmt.Errorf("connection document bindDN is invalid")
	}
	return out, nil
}

// validateEntryDN uses parsed RDNs so escaping and case changes cannot escape the ownership boundary.
// A nil namespaceExists requires the namespace prefix; otherwise an unprefixed RDN
// must not begin with another namespace's name.
func validateEntryDN(raw, namespace string, bases []string, namespaceExists func(string) (bool, error)) error {
	dn, err := ldap.ParseDN(raw)
	if err != nil || len(dn.RDNs) < 2 {
		return fmt.Errorf("entry requires a valid child DN")
	}
	for _, rdn := range dn.RDNs {
		if len(rdn.Attributes) != 1 {
			return fmt.Errorf("multivalued RDNs are not permitted")
		}
	}
	value := strings.ToLower(dn.RDNs[0].Attributes[0].Value)
	prefixed := strings.HasPrefix(value, namespace+".")
	if !prefixed && namespaceExists == nil {
		return fmt.Errorf("entry RDN must start with its namespace followed by a dot")
	}
	if err := requireAllowedParent(dn, bases); err != nil {
		return err
	}
	if prefixed {
		return nil
	}
	first, _, _ := strings.Cut(value, ".")
	if len(validation.IsDNS1123Label(first)) > 0 {
		return nil
	}
	exists, err := namespaceExists(first)
	if err != nil {
		return fmt.Errorf("cannot check the entry RDN against namespace names: %w", err)
	}
	if exists {
		return fmt.Errorf("an unprefixed entry RDN must not start with a namespace name")
	}
	return nil
}

func requireAllowedParent(dn *ldap.DN, bases []string) error {
	parent := &ldap.DN{RDNs: dn.RDNs[1:]}
	for _, rawBase := range bases {
		base, err := ldap.ParseDN(rawBase)
		if err != nil || len(base.RDNs) == 0 {
			return fmt.Errorf("provider has an invalid allowed base")
		}
		for _, rdn := range base.RDNs {
			if len(rdn.Attributes) != 1 {
				return fmt.Errorf("provider allowed bases must not contain multivalued RDNs")
			}
		}
		if parent.EqualFold(base) {
			return nil
		}
	}
	return fmt.Errorf("entry must be a direct child of an allowed base")
}

// providerSettings authorizes the reference before any credentials are retrieved.
func providerSettings(ctx context.Context, k client.Client, entry *entryapi.Entry) (configapi.ProviderCredentials, identityScope, error) {
	scope := identityScope{namespace: entry.Namespace}
	if _, err := parseDN(entry.Spec.ForProvider.DN); err != nil {
		return configapi.ProviderCredentials{}, scope, err
	}
	ref := entry.GetProviderConfigReference()
	if ref == nil || ref.Name == "" {
		return configapi.ProviderCredentials{}, scope, fmt.Errorf("a provider configuration reference is required")
	}
	var creds configapi.ProviderCredentials
	switch ref.Kind {
	case "ProviderConfig":
		pc := &configapi.ProviderConfig{}
		if err := k.Get(ctx, types.NamespacedName{Namespace: entry.Namespace, Name: ref.Name}, pc); err != nil {
			return creds, scope, err
		}
		creds = pc.Spec.Credentials
		if creds.SecretRef == nil || (creds.SecretRef.Namespace != "" && creds.SecretRef.Namespace != entry.Namespace) {
			return creds, scope, fmt.Errorf("namespaced provider credentials must remain in the entry namespace")
		}
		copy := *creds.SecretRef
		copy.Namespace = entry.Namespace
		creds.SecretRef = &copy
	case "ClusterProviderConfig":
		pc := &configapi.ClusterProviderConfig{}
		if err := k.Get(ctx, types.NamespacedName{Name: ref.Name}, pc); err != nil {
			return creds, scope, err
		}
		scope.shared = true
		scope.bases = pc.Spec.AllowedBases
		selector, err := metav1.LabelSelectorAsSelector(pc.Spec.NamespaceSelector)
		if pc.Spec.NamespaceSelector == nil || err != nil || selector.Empty() {
			return creds, scope, fmt.Errorf("cluster provider requires a valid nonempty namespace selector")
		}
		namespace := &corev1.Namespace{}
		if err := k.Get(ctx, types.NamespacedName{Name: entry.Namespace}, namespace); err != nil {
			return creds, scope, err
		}
		if !selector.Matches(labels.Set(namespace.Labels)) {
			return creds, scope, fmt.Errorf("entry namespace is not authorized by the directory backend")
		}
		if slices.Contains(pc.Spec.UnprefixedNamespaces, entry.Namespace) {
			scope.namespaceExists = func(name string) (bool, error) {
				err := k.Get(ctx, types.NamespacedName{Name: name}, &corev1.Namespace{})
				if apierrors.IsNotFound(err) {
					return false, nil
				}
				return err == nil, err
			}
		}
		if err := scope.authorize(entry.Spec.ForProvider.DN); err != nil {
			return creds, scope, err
		}
		for _, source := range []string{meta.GetExternalName(entry), entry.Status.AtProvider.DN} {
			if source == "" {
				continue
			}
			if _, err := identityUUID(source); err == nil {
				continue
			}
			if err := scope.authorize(source); err != nil {
				return creds, scope, err
			}
		}
		creds = pc.Spec.Credentials
		if creds.SecretRef == nil || creds.SecretRef.Namespace == "" {
			return creds, scope, fmt.Errorf("shared credentials require an explicit Secret namespace")
		}
	default:
		return creds, scope, fmt.Errorf("unsupported provider configuration kind")
	}
	if creds.Source != xpv2.CredentialsSourceSecret || creds.SecretRef == nil || creds.SecretRef.Name == "" || creds.SecretRef.Key == "" || creds.Env != nil || creds.Fs != nil {
		return creds, scope, fmt.Errorf("provider credentials require source Secret and a complete secretRef")
	}
	return creds, scope, nil
}

func connectionSettings(ctx context.Context, k client.Client, entry *entryapi.Entry) (ConnectionDocument, identityScope, error) {
	creds, scope, err := providerSettings(ctx, k, entry)
	if err != nil {
		return ConnectionDocument{}, scope, err
	}
	data, err := resource.CommonCredentialExtractor(ctx, creds.Source, k, creds.CommonCredentialSelectors)
	if err != nil {
		return ConnectionDocument{}, scope, fmt.Errorf("read LDAP credentials: %w", err)
	}
	cfg, err := parseConnection(data)
	if err != nil {
		return cfg, scope, err
	}
	if scope.shared && !*cfg.TLS {
		return cfg, scope, fmt.Errorf("shared credentials require verified TLS")
	}
	return cfg, scope, nil
}
func dialLDAP(ctx context.Context, spec ConnectionDocument) (*ldap.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	address := net.JoinHostPort(spec.Host, strconv.Itoa(spec.Port))
	raw, err := (&net.Dialer{Timeout: ldapTimeout}).DialContext(ctx, "tcp", address)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, directoryError("connect", err)
	}
	// Interrupt TLS and Bind immediately on cancellation. The external client installs
	// its own lifetime callback before any subsequent LDAP operation.
	socket := raw
	stop := context.AfterFunc(ctx, func() { _ = socket.Close() })
	defer stop()
	initialDeadline := time.Now().Add(ldapTimeout)
	if deadline, ok := ctx.Deadline(); ok && deadline.Before(initialDeadline) {
		initialDeadline = deadline
	}
	if err := raw.SetDeadline(initialDeadline); err != nil {
		raw.Close()
		return nil, directoryError("set connection deadline", err)
	}
	if *spec.TLS {
		serverName := spec.TLSServerName
		if serverName == "" {
			serverName = spec.Host
		}
		secured := tls.Client(raw, &tls.Config{MinVersion: tls.VersionTLS12, ServerName: serverName})
		if err := secured.HandshakeContext(ctx); err != nil {
			raw.Close()
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, directoryError("TLS handshake", err)
		}
		raw = secured
	}
	conn := ldap.NewConn(raw, *spec.TLS)
	conn.SetTimeout(ldapTimeout)
	conn.Start()
	if err := conn.Bind(spec.BindDN, spec.Password); err != nil {
		conn.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, directoryError("bind", err)
	}
	deadline, _ := ctx.Deadline()
	if err := raw.SetDeadline(deadline); err != nil {
		conn.Close()
		return nil, directoryError("set connection deadline", err)
	}
	if err := ctx.Err(); err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}

// LDAP diagnostics can quote rejected values. Keep credentials out of conditions and events.
func directoryError(operation string, err error) error {
	var ldapErr *ldap.Error
	if errors.As(err, &ldapErr) {
		return fmt.Errorf("LDAP %s failed (result %d)", operation, ldapErr.ResultCode)
	}
	return fmt.Errorf("LDAP %s failed", operation)
}
