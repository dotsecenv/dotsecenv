package policy

import (
	"fmt"
	"slices"
	"sort"

	"github.com/dotsecenv/dotsecenv/pkg/dotsecenv/config"
)

// Apply intersects the user's config with the policy's effective allow-lists,
// raises the user's behavior.* fields to the policy's floor, and overrides
// gpg.program with the policy's value.
// Returns the constrained Config plus warnings describing what changed.
// Returns cfg unchanged when p is empty (no policy enforced).
//
// Allow-list semantics (intersection): user's `approved_algorithms` is
// narrowed by policy; user's `vault` list is filtered by `approved_vault_paths`.
//
// Behavior semantics (stricter wins): a policy `behavior.*` value is a floor.
// Each field lists its values least strict first (behaviorField.values). A
// policy value later in that list replaces the user's with a "policy
// overrides user X" warning; a user value later in the list is kept with no
// warning.
// `post_quantum_encryption` is a level, ordered off < warn < require, and
// follows the same rule.
//
// gpg.program semantics (policy overrides user): paths have no order, so the
// policy value replaces the user's. A different value emits a "policy
// overrides user gpg.program" warning.
//
// Cross-fragment scalar conflicts (later fragment changes a value set by an
// earlier one) are surfaced separately as `policy conflict` warnings —
// independent of whether the policy overrides any user value.
func Apply(cfg config.Config, p Policy) (config.Config, []string) {
	if p.Empty() {
		return cfg, nil
	}

	var warnings []string

	polAlgos, _ := p.MergedApprovedAlgorithms()
	if len(polAlgos) > 0 {
		intersected, w := intersectApprovedAlgorithms(cfg.ApprovedAlgorithms, polAlgos)
		cfg.ApprovedAlgorithms = intersected
		warnings = append(warnings, w...)
	}

	polVaultPatterns, _ := p.MergedApprovedVaultPaths()
	if len(polVaultPatterns) > 0 {
		filtered, w := filterApprovedVaults(cfg.Vault, p)
		cfg.Vault = filtered
		warnings = append(warnings, w...)
	}

	// Cross-fragment conflict warnings come from MergedBehavior and
	// MergedGPGProgram; user-override warnings come from the steps below.
	polBehavior, behaviorOrigins, behaviorConflicts := p.MergedBehavior()
	warnings = append(warnings, behaviorConflicts...)
	cfg.Behavior, warnings = applyBehaviorFloor(cfg.Behavior, polBehavior, behaviorOrigins, warnings)

	polGPGProgram, polGPGOrigin, gpgConflicts := p.MergedGPGProgram()
	warnings = append(warnings, gpgConflicts...)
	if polGPGProgram != "" {
		if cfg.GPG.Program != "" && cfg.GPG.Program != polGPGProgram {
			warnings = append(warnings, fmt.Sprintf(
				"policy overrides user gpg.program: user value %q replaced by %q from %s",
				cfg.GPG.Program, polGPGProgram, polGPGOrigin,
			))
		}
		cfg.GPG.Program = polGPGProgram
	}

	return cfg, warnings
}

// applyBehaviorFloor raises each behavior.* sub-field to the policy's value
// when the policy's value comes later in the field's values list. A user
// value that is already stricter than the policy is kept. When policy raises
// an explicit user value, it appends a "policy overrides user behavior.X"
// warning so the change is visible. Returns the updated BehaviorConfig and warnings slice.
func applyBehaviorFloor(user, pol config.BehaviorConfig, polOrigins map[string]string, warnings []string) (config.BehaviorConfig, []string) {
	for _, fld := range behaviorFields {
		polVal := fld.get(pol)
		if polVal == nil {
			continue // policy doesn't constrain this field
		}
		userVal := fld.get(user)
		if userVal != nil && slices.Index(fld.values, *userVal) > slices.Index(fld.values, *polVal) {
			continue // user is stricter than the policy floor
		}
		if userVal != nil && *userVal != *polVal {
			warnings = append(warnings, fmt.Sprintf(
				"policy overrides user %s: user value %v replaced by %v from %s",
				fld.name, *userVal, *polVal, polOrigins[fld.name],
			))
		}
		fld.set(&user, polVal)
	}

	// The post-quantum level is ordered off < warn < require.
	userLevel := user.PostQuantumEncryption
	effective := config.StricterPostQuantum(userLevel, pol.PostQuantumEncryption)
	if userLevel != "" && effective != userLevel {
		warnings = append(warnings, fmt.Sprintf(
			"policy overrides user %s: user value %v replaced by %v from %s",
			postQuantumField, userLevel, effective, polOrigins[postQuantumField],
		))
	}
	user.PostQuantumEncryption = effective
	return user, warnings
}

// intersectApprovedAlgorithms narrows the user's allow-list to entries also
// permitted by policy. Same-algo entries: take user_curves ∩ policy_curves
// and max(user_min_bits, policy_min_bits) — the stricter of the two governs.
// User entries with no matching policy entry are dropped with a warning.
func intersectApprovedAlgorithms(user, policy []config.ApprovedAlgorithm) ([]config.ApprovedAlgorithm, []string) {
	polByAlgo := map[string]config.ApprovedAlgorithm{}
	for _, a := range policy {
		polByAlgo[a.Algo] = a
	}

	var (
		out      []config.ApprovedAlgorithm
		warnings []string
	)

	for _, u := range user {
		pol, ok := polByAlgo[u.Algo]
		if !ok {
			warnings = append(warnings, fmt.Sprintf(
				"policy excludes %s from your approved_algorithms",
				u.Algo,
			))
			continue
		}

		merged := config.ApprovedAlgorithm{
			Algo:    u.Algo,
			MinBits: maxInt(u.MinBits, pol.MinBits),
		}

		// Curves: intersection. Empty on either side means "all curves in the
		// family", so the other side governs.
		switch {
		case len(u.Curves) == 0 && len(pol.Curves) == 0:
			// both unconstrained; merged.Curves stays nil
		case len(u.Curves) == 0:
			merged.Curves = append([]string{}, pol.Curves...)
		case len(pol.Curves) == 0:
			merged.Curves = append([]string{}, u.Curves...)
		default:
			polSet := map[string]struct{}{}
			for _, c := range pol.Curves {
				polSet[c] = struct{}{}
			}
			for _, c := range u.Curves {
				if _, ok := polSet[c]; ok {
					merged.Curves = append(merged.Curves, c)
				}
			}
			if len(merged.Curves) == 0 {
				warnings = append(warnings, fmt.Sprintf(
					"policy and your approved_algorithms have no common curves for %s; this algorithm is now unusable",
					u.Algo,
				))
				continue
			}
			sort.Strings(merged.Curves)
		}

		if u.MinBits != merged.MinBits {
			warnings = append(warnings, fmt.Sprintf(
				"policy raises min_bits for %s from %d to %d",
				u.Algo, u.MinBits, merged.MinBits,
			))
		}

		out = append(out, merged)
	}

	return out, warnings
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

// filterApprovedVaults retains only the user vault paths that match at least
// one of the policy's approved_vault_paths patterns. Dropped paths produce
// warnings explaining the policy attribution.
func filterApprovedVaults(userVaults []string, p Policy) ([]string, []string) {
	var (
		out      []string
		warnings []string
	)
	for _, v := range userVaults {
		if p.IsVaultPathAllowed(v) {
			out = append(out, v)
			continue
		}
		patterns, _ := p.MergedApprovedVaultPaths()
		warnings = append(warnings, fmt.Sprintf(
			"policy filters vault path %s (not matched by approved_vault_paths: %v)",
			v, patterns,
		))
	}
	return out, warnings
}
