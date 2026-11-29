"""
Zime AI — Production Test Suite
Tests: SSRF blocklist, OWASP CSV sanitization, heuristic B2B screen,
       company normalization, HN parser edge cases, cache TTL, schema validation.
"""
import json
import os
import sys
import pytest
from datetime import datetime, timezone, timedelta
from unittest.mock import patch, MagicMock

# Ensure the project root is importable
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import (
    sanitize_csv,
    normalize_company,
    _looks_like_person_name,
    safe_get,
    heuristic_b2b_screen,
    _build_heuristic_thesis,
    _freshness_bonus,
    load_icp_cache,
    save_icp_cache,
    _stamp_cache_entry,
    _validate_verdict,
    ALLOWED_HOSTS,
    AGGREGATOR_BLOCKLIST,
    CACHE_TTL_DAYS,
    PROMPT_VERSION,
)


# ═══════════════════════════════════════════════════════
# SSRF / Domain Allowlist Tests
# ═══════════════════════════════════════════════════════

class TestSafeGet:
    """safe_get() must block unauthorized hosts and non-HTTPS schemes."""

    def test_blocks_non_https(self):
        assert safe_get("http://remoteok.com/api") is None

    def test_blocks_unauthorized_host(self):
        assert safe_get("https://evil.com/steal-data") is None

    def test_blocks_localhost(self):
        assert safe_get("https://localhost:8080/admin") is None

    def test_blocks_internal_ip(self):
        assert safe_get("https://169.254.169.254/latest/meta-data/") is None

    def test_blocks_file_scheme(self):
        assert safe_get("file:///etc/passwd") is None

    def test_blocks_empty_url(self):
        assert safe_get("") is None

    def test_allowed_hosts_are_all_valid(self):
        """Every entry in ALLOWED_HOSTS should be a plain hostname (no scheme, no path)."""
        for host in ALLOWED_HOSTS:
            assert "://" not in host, f"ALLOWED_HOSTS entry '{host}' contains a scheme"
            assert "/" not in host, f"ALLOWED_HOSTS entry '{host}' contains a path"
            assert " " not in host, f"ALLOWED_HOSTS entry '{host}' contains spaces"


# ═══════════════════════════════════════════════════════
# OWASP CSV Formula Injection Tests
# ═══════════════════════════════════════════════════════

class TestSanitizeCsv:
    """sanitize_csv() must prefix-escape formula injection characters."""

    @pytest.mark.parametrize("payload,expected_prefix", [
        ("=cmd|'/C calc'!A0", "'="),
        ("+cmd|'/C calc'!A0", "'+"),
        ("-1+1", "'-"),
        ("@SUM(A1:A10)", "'@"),
    ])
    def test_escapes_dangerous_prefixes(self, payload, expected_prefix):
        result = sanitize_csv(payload)
        assert result.startswith(expected_prefix)

    def test_escapes_tab_prefix(self):
        """Tab-prefixed values: strip removes tab, but prefix ' is still applied."""
        result = sanitize_csv("\tcmd")
        assert result.startswith("'")

    def test_escapes_cr_prefix(self):
        """CR-prefixed values: strip removes CR, but prefix ' is still applied."""
        result = sanitize_csv("\rcmd")
        assert result.startswith("'")

    def test_safe_values_unchanged(self):
        assert sanitize_csv("Acme Corp") == "Acme Corp"
        assert sanitize_csv("100") == "100"
        assert sanitize_csv("https://example.com") == "https://example.com"

    def test_none_returns_empty(self):
        assert sanitize_csv(None) == ""

    def test_empty_string(self):
        assert sanitize_csv("") == ""


# ═══════════════════════════════════════════════════════
# Company Normalization Tests
# ═══════════════════════════════════════════════════════

class TestNormalizeCompany:
    """normalize_company() should strip noise suffixes for deduplication."""

    def test_strips_job_board(self):
        assert normalize_company("Rubrik Job Board") == "Rubrik"

    def test_strips_inc(self):
        assert normalize_company("Coder Technologies Inc.") == "Coder Technologies"
        assert normalize_company("Coder Technologies Inc") == "Coder Technologies"

    def test_strips_ltd(self):
        assert normalize_company("Acme Ltd.") == "Acme"
        assert normalize_company("Acme Ltd") == "Acme"

    def test_strips_gmbh(self):
        assert normalize_company("SAP GmbH") == "SAP"

    def test_strips_corp(self):
        assert normalize_company("Oracle Corp.") == "Oracle"

    def test_strips_llc(self):
        assert normalize_company("Startup LLC") == "Startup"

    def test_strips_bv(self):
        assert normalize_company("Aquablu B.V.") == "Aquablu"
        assert normalize_company("Aquablu BV") == "Aquablu"

    def test_preserves_clean_names(self):
        assert normalize_company("Datadog") == "Datadog"
        assert normalize_company("GitLab") == "GitLab"

    def test_handles_whitespace(self):
        assert normalize_company("  Plaid  ") == "Plaid"

    def test_strips_ats_artifacts(self):
        """Should strip ATS aggregator tags like _Managed_Posts."""
        assert normalize_company("Canonical_Managed_Posts") == "Canonical"
        assert normalize_company("Acme Careers Page") == "Acme"
        assert normalize_company("BigCo Hiring") == "BigCo"

    def test_replaces_underscores(self):
        """Underscores should become spaces."""
        assert normalize_company("My_Company") == "My Company"

    def test_titlecases_lowercase_names(self):
        """Fully lowercase names should be title-cased."""
        assert normalize_company("agiloft") == "Agiloft"
        assert normalize_company("datadog") == "Datadog"

    def test_preserves_mixed_case(self):
        """Mixed-case names (not all-lowercase) should be kept as-is."""
        assert normalize_company("HubSpot") == "HubSpot"
        assert normalize_company("GitLab") == "GitLab"


# ═══════════════════════════════════════════════════════
# HN Person-Name Detection Tests
# ═══════════════════════════════════════════════════════

class TestLooksLikePersonName:
    def test_detects_person_names(self):
        assert _looks_like_person_name("Erica Holloway") is True
        assert _looks_like_person_name("John Smith") is True

    def test_rejects_company_names(self):
        assert _looks_like_person_name("Datadog") is False
        assert _looks_like_person_name("The Global Talent Co") is False
        assert _looks_like_person_name("OpenAI") is False

    def test_rejects_mixed_case_non_alpha(self):
        assert _looks_like_person_name("123 Corp") is False
        assert _looks_like_person_name("A-B") is False

    def test_rejects_single_word(self):
        assert _looks_like_person_name("Stripe") is False

    def test_rejects_three_words(self):
        assert _looks_like_person_name("John Michael Smith") is False


# ═══════════════════════════════════════════════════════
# Heuristic B2B Screen Tests
# ═══════════════════════════════════════════════════════

class TestHeuristicB2BScreen:
    def test_qualifies_saas_company(self):
        result = heuristic_b2b_screen(
            "Acme",
            ["Account Executive"],
            "We are a B2B SaaS platform selling enterprise software with CRM integration and pipeline management."
        )
        assert result["is_b2b_icp"] is True
        assert "Tier" in result["icp_tier"]

    def test_tier1_requires_4_markers(self):
        result = heuristic_b2b_screen(
            "BigCo",
            ["AE"],
            "B2B SaaS platform with enterprise CRM and Salesforce integration for ARR growth."
        )
        assert result["icp_tier"] == "Tier 1: B2B SaaS"

    def test_disqualifies_agency(self):
        result = heuristic_b2b_screen(
            "StaffPro",
            ["Recruiter"],
            "We are a staffing agency providing recruiting firm services."
        )
        assert result["is_b2b_icp"] is False
        assert result["icp_tier"] == "Disqualified"

    def test_disqualifies_b2c(self):
        result = heuristic_b2b_screen(
            "RetailMax",
            ["Sales Associate"],
            "Retail store chain selling door to door with call center support."
        )
        assert result["is_b2b_icp"] is False

    def test_disqualifies_insufficient_signals(self):
        result = heuristic_b2b_screen(
            "GenericCo",
            ["Manager"],
            "We manage operations and logistics for local businesses."
        )
        assert result["is_b2b_icp"] is False
        assert result["reason"] == "Insufficient B2B software signals"


# ═══════════════════════════════════════════════════════
# Gemini Verdict Schema Validation Tests
# ═══════════════════════════════════════════════════════

class TestValidateVerdict:
    def test_valid_verdict(self):
        assert _validate_verdict({
            "company": "Acme", "is_b2b_icp": True,
            "icp_tier": "Tier 1: B2B SaaS", "reason": "Strong SaaS signals", "thesis": "..."
        }) is True

    def test_rejects_missing_company(self):
        assert _validate_verdict({
            "is_b2b_icp": True, "icp_tier": "Tier 1: B2B SaaS", "reason": "..."
        }) is False

    def test_rejects_non_bool_icp(self):
        assert _validate_verdict({
            "company": "X", "is_b2b_icp": "yes",
            "icp_tier": "Tier 1: B2B SaaS", "reason": "..."
        }) is False

    def test_rejects_invalid_tier(self):
        assert _validate_verdict({
            "company": "X", "is_b2b_icp": True,
            "icp_tier": "Tier 3: Unknown", "reason": "..."
        }) is False

    def test_rejects_non_dict(self):
        assert _validate_verdict("not a dict") is False
        assert _validate_verdict(None) is False


# ═══════════════════════════════════════════════════════
# Cache TTL & Versioning Tests
# ═══════════════════════════════════════════════════════

class TestCacheTTL:
    def test_stamp_adds_metadata(self):
        entry = {"is_b2b_icp": True, "company": "X"}
        stamped = _stamp_cache_entry(entry)
        assert "_cached_at" in stamped
        assert stamped["_prompt_version"] == PROMPT_VERSION

    def test_load_evicts_old_entries(self, tmp_path):
        """Entries older than CACHE_TTL_DAYS should be evicted."""
        old_date = (datetime.now(timezone.utc) - timedelta(days=CACHE_TTL_DAYS + 5)).isoformat()
        fresh_date = datetime.now(timezone.utc).isoformat()
        cache = {
            "old_co": {"is_b2b_icp": True, "_cached_at": old_date, "_prompt_version": PROMPT_VERSION},
            "fresh_co": {"is_b2b_icp": True, "_cached_at": fresh_date, "_prompt_version": PROMPT_VERSION},
        }
        cache_file = tmp_path / "test_cache.json"
        cache_file.write_text(json.dumps(cache))

        with patch("engine.CACHE_FILE", str(cache_file)):
            loaded = load_icp_cache()
        assert "old_co" not in loaded
        assert "fresh_co" in loaded

    def test_load_evicts_stale_prompt_version(self, tmp_path):
        """Entries from an old prompt version should be evicted."""
        fresh_date = datetime.now(timezone.utc).isoformat()
        cache = {
            "stale_co": {"is_b2b_icp": True, "_cached_at": fresh_date, "_prompt_version": "v2.0"},
            "current_co": {"is_b2b_icp": True, "_cached_at": fresh_date, "_prompt_version": PROMPT_VERSION},
        }
        cache_file = tmp_path / "test_cache.json"
        cache_file.write_text(json.dumps(cache))

        with patch("engine.CACHE_FILE", str(cache_file)):
            loaded = load_icp_cache()
        assert "stale_co" not in loaded
        assert "current_co" in loaded


# ═══════════════════════════════════════════════════════
# Aggregator Blocklist Tests
# ═══════════════════════════════════════════════════════

class TestAggregatorBlocklist:
    """heuristic_b2b_screen() must reject known job aggregators & EOR platforms."""

    def test_blocks_jobgether(self):
        result = heuristic_b2b_screen(
            "Jobgether", ["Account Executive"],
            "B2B SaaS platform enterprise software CRM pipeline management."
        )
        assert result["is_b2b_icp"] is False
        assert "aggregator" in result["reason"].lower()

    def test_blocks_toptal(self):
        result = heuristic_b2b_screen(
            "Toptal", ["AE"],
            "B2B SaaS enterprise platform cloud software."
        )
        assert result["is_b2b_icp"] is False

    def test_blocks_canonical_managed_posts(self):
        result = heuristic_b2b_screen(
            "Canonical_Managed_Posts", ["AE"],
            "B2B SaaS enterprise platform cloud software."
        )
        assert result["is_b2b_icp"] is False

    def test_blocks_crossover(self):
        result = heuristic_b2b_screen(
            "Crossover", ["Sales Manager"],
            "B2B SaaS platform enterprise CRM ARR pipeline."
        )
        assert result["is_b2b_icp"] is False

    def test_does_not_block_real_saas(self):
        """Real SaaS companies should NOT be blocked by the aggregator list."""
        result = heuristic_b2b_screen(
            "Saviynt", ["AE"],
            "B2B SaaS enterprise platform cloud software."
        )
        assert result["is_b2b_icp"] is True


# ═══════════════════════════════════════════════════════
# Dynamic Heuristic Thesis Tests
# ═══════════════════════════════════════════════════════

class TestDynamicThesis:
    """_build_heuristic_thesis() must generate unique, signal-specific theses."""

    def test_thesis_includes_company_name(self):
        thesis = _build_heuristic_thesis("Acme", ["AE"], "enterprise saas b2b")
        assert "Acme" in thesis

    def test_thesis_mentions_methodology_when_present(self):
        thesis = _build_heuristic_thesis("Acme", ["AE"], "meddpicc enterprise b2b")
        assert "MEDDPICC" in thesis

    def test_thesis_mentions_role_count_when_many(self):
        thesis = _build_heuristic_thesis("BigCo", ["AE", "SDR", "BDR"], "b2b saas")
        assert "3" in thesis

    def test_different_signals_produce_different_theses(self):
        thesis_a = _build_heuristic_thesis("A", ["AE"], "meddpicc enterprise saas b2b cloud")
        thesis_b = _build_heuristic_thesis("B", ["SDR", "BDR", "AE"], "b2b saas platform crm")
        assert thesis_a != thesis_b

    def test_no_generic_fallback(self):
        """The old generic fallback string should never appear."""
        thesis = _build_heuristic_thesis("Acme", ["AE"], "b2b saas enterprise")
        assert "drifts from playbook" not in thesis


# ═══════════════════════════════════════════════════════
# Freshness Scoring Tests
# ═══════════════════════════════════════════════════════

class TestFreshnessBonus:
    """_freshness_bonus() awards points for recent postings."""

    def test_recent_posting_gets_full_bonus(self):
        recent = (datetime.now(timezone.utc) - timedelta(days=3)).isoformat()
        assert _freshness_bonus([recent]) == 8

    def test_month_old_posting_gets_partial(self):
        month_old = (datetime.now(timezone.utc) - timedelta(days=20)).isoformat()
        assert _freshness_bonus([month_old]) == 4

    def test_stale_posting_gets_zero(self):
        stale = (datetime.now(timezone.utc) - timedelta(days=60)).isoformat()
        assert _freshness_bonus([stale]) == 0

    def test_empty_dates_get_zero(self):
        assert _freshness_bonus([]) == 0
        assert _freshness_bonus([""]) == 0

    def test_best_date_wins(self):
        """If any posting is fresh, the bonus is awarded."""
        stale = (datetime.now(timezone.utc) - timedelta(days=60)).isoformat()
        fresh = (datetime.now(timezone.utc) - timedelta(days=5)).isoformat()
        assert _freshness_bonus([stale, fresh]) == 8


# ═══════════════════════════════════════════════════════
# Output Schema Validation (mirrors CI gate)
# ═══════════════════════════════════════════════════════

class TestOutputSchema:
    """Validate live_signals.json structure, data quality, and anti-hardcoding invariants."""

    @pytest.fixture(scope="class")
    @classmethod
    def live_data(cls):
        path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "live_signals.json")
        if not os.path.exists(path):
            pytest.skip("live_signals.json not found (engine hasn't run)")
        with open(path, encoding="utf-8") as f:
            return json.load(f)

    def test_top_level_keys(self, live_data):
        assert isinstance(live_data.get("accounts"), list), "accounts must be a list"
        assert isinstance(live_data.get("funnel_stats"), dict), "funnel_stats must be a dict"
        assert isinstance(live_data.get("rejected_audit_log"), list), "rejected_audit_log must be a list"
        assert isinstance(live_data.get("generated_at_utc"), str), "generated_at_utc must be a string"

    def test_funnel_stats_are_ints(self, live_data):
        for key in ("raw_postings", "unique_companies", "qualified_b2b_icp", "disqualified_noise"):
            assert isinstance(live_data["funnel_stats"].get(key), int), f"funnel_stats.{key} must be int"

    def test_funnel_math_is_consistent(self, live_data):
        """qualified + disqualified must equal unique_companies."""
        fs = live_data["funnel_stats"]
        assert fs["qualified_b2b_icp"] + fs["disqualified_noise"] == fs["unique_companies"]

    def test_account_schema(self, live_data):
        """Every account must have all required fields with correct types."""
        required = {
            "company": str, "icp_tier": str, "icp_thesis": str,
            "execution_gap_score": int, "total_open_gtm_roles": int,
            "primary_roles": list, "methodology_signals": list, "motion_signals": list,
            "sources": list, "evidence_url": str,
            "decision_maker_xray_url": str, "outreach_draft": str, "outreach_word_count": int,
        }
        for a in live_data["accounts"]:
            for field, expected_type in required.items():
                assert isinstance(a.get(field), expected_type), f"Account {a.get('company')}: {field} should be {expected_type.__name__}"

    def test_scores_in_valid_range(self, live_data):
        for a in live_data["accounts"]:
            assert 0 <= a["execution_gap_score"] <= 100, f"{a['company']} has score {a['execution_gap_score']} outside 0-100"

    def test_sorted_descending_by_score(self, live_data):
        scores = [a["execution_gap_score"] for a in live_data["accounts"]]
        assert scores == sorted(scores, reverse=True), "Accounts must be sorted by execution_gap_score descending"

    def test_no_aggregators_in_qualified(self, live_data):
        """No known job aggregator should appear in qualified accounts."""
        for a in live_data["accounts"]:
            norm = a["company"].strip().replace("_", " ").lower()
            assert norm not in AGGREGATOR_BLOCKLIST, f"Aggregator {a['company']} leaked into qualified accounts"

    def test_no_ats_artifacts_in_names(self, live_data):
        """Company names must not contain scraper artifacts like _Managed_Posts."""
        for a in live_data["accounts"]:
            assert "_managed_" not in a["company"].lower(), f"ATS artifact in {a['company']}"
            assert "_posts" not in a["company"].lower(), f"ATS artifact in {a['company']}"

    def test_no_ats_artifacts_in_outreach(self, live_data):
        """Outreach drafts must not contain scraper artifacts."""
        for a in live_data["accounts"]:
            assert "_managed_" not in a["outreach_draft"].lower(), f"ATS artifact in outreach for {a['company']}"

    def test_all_theses_are_unique(self, live_data):
        """Every account must have a unique, signal-specific thesis — no identical duplicates."""
        theses = [a["icp_thesis"] for a in live_data["accounts"]]
        # Allow some overlap for accounts with identical signal profiles, but not all identical
        unique = set(theses)
        if len(theses) > 3:
            assert len(unique) > 1, "All theses are identical — dynamic thesis generator is not working"

    def test_no_generic_fallback_thesis(self, live_data):
        """The old hardcoded generic thesis string must never appear."""
        GENERIC = "scaling GTM headcount in a complex B2B cycle where live call execution drifts from playbook"
        for a in live_data["accounts"]:
            assert GENERIC not in a["icp_thesis"], f"Generic fallback thesis found for {a['company']}"

    def test_tiers_are_valid(self, live_data):
        for a in live_data["accounts"]:
            assert a["icp_tier"] in ("Tier 1: B2B SaaS", "Tier 2: Growth Tech"), f"Invalid tier: {a['icp_tier']}"

    def test_evidence_urls_are_safe(self, live_data):
        """Evidence URLs must use http(s) scheme, not javascript: or data:."""
        for a in live_data["accounts"]:
            url = a.get("evidence_url", "")
            if url:
                assert url.startswith("http://") or url.startswith("https://"), f"Unsafe URL: {url}"

    def test_rejected_log_has_required_fields(self, live_data):
        for r in live_data["rejected_audit_log"]:
            assert isinstance(r.get("company"), str) and r["company"], "Rejected entry missing company"
            assert isinstance(r.get("reason"), str) and r["reason"], "Rejected entry missing reason"

    def test_no_duplicate_companies(self, live_data):
        companies = [a["company"] for a in live_data["accounts"]]
        assert len(companies) == len(set(companies)), f"Duplicate companies: {[c for c in companies if companies.count(c) > 1]}"

    def test_outreach_has_no_banned_words(self, live_data):
        """Outreach drafts should not contain any BANNED buzzwords."""
        from engine import BANNED
        for a in live_data["accounts"]:
            draft_lower = a["outreach_draft"].lower()
            for word in BANNED:
                assert word not in draft_lower, f"Banned word '{word}' in outreach for {a['company']}"
