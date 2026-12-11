// AegisGate Lens — schema.js
// Event schema validator for telemetry and detection events.
//
// Per the architecture doc Section 12 (F-09) and the threat model, every
// event sent from the content script to the service worker (and from
// the SW to the backend) must be validated against this schema before
// transmission. The schema is the contract that guarantees no prompt
// content, no URLs, no page content, no user IDs ever leak.
//
// Apache 2.0. Copyright 2026 AegisGate Security, LLC.

(function (global) {
  'use strict';

  // The 6 facets. The "facet" field on every detection is the
  // discriminator that says which facet fired. Per the v0.2
  // architecture doc, facets are identified by their human-readable
  // name (not a numeric ID) so that logs and events are readable
  // and so the facet name matches the category prefix
  // (e.g. pii_ssn starts with pii, secret_aws_key starts with
  // secrets).
  //
  // The 4 regex facets are fully implemented in v0.1.0-beta. The
  // 2 ML facets (toxicity, prompt_injection) are reserved for
  // Step 3h.
  var VALID_FACETS = ['pii', 'secrets', 'xss', 'compliance', 'toxicity', 'prompt_injection', 'ml_threat', 'attack_patterns', 'ot_protocols'];

  // The category enum. 65 categories across the 6 facets.
  // Source: the v0.2 architecture doc Appendix B and the v0.2 schema
  // implementation. We re-implement from the spec, not from the old code.
  //
  // Format: { facetName: [category, category, ...] }
  var VALID_CATEGORIES = {
    pii: [
      'pii_ssn', 'pii_ssn_last4', 'pii_email', 'pii_email_intl',
      'pii_phone', 'pii_phone_intl_loose', 'pii_phone_intl_strict',
      'pii_credit_card', 'pii_credit_card_loose', 'pii_credit_card_mastercard',
      'pii_credit_card_amex',
      'pii_address', 'pii_dob', 'pii_driver_license',
      'pii_driver_license_international', 'pii_passport', 'pii_passport_generic',
      'pii_passport_au', 'pii_passport_ca', 'pii_passport_de',
      'pii_passport_eu', 'pii_passport_fr', 'pii_passport_uk',
      'pii_bip39_seed',
      'pii_tax_id', 'pii_tax_id_ch', 'pii_bank_account',
      'pii_ip_address', 'pii_ip_address_v6', 'pii_ipv6',
      'pii_nhs_uk', 'pii_tfn_au',
      'pii_aadhaar_in', 'pii_cpf_br', 'pii_sin_ca',
      'pii_iban', 'pii_visa',
      'pii_residence_ca', 'pii_residence_uk', 'pii_residence_us',
      'pii_digital_paypal', 'pii_digital_stripe', 'pii_digital_venmo',
      'pii_digital_cashapp', 'pii_nid_de', 'pii_nid_es',
      'pii_nid_fr', 'pii_nid_it', 'pii_nid_jp',
      'pii_crypto_btc', 'pii_crypto_eth', 'pii_crypto_bnb',
      'pii_crypto_ltc', 'pii_crypto_sol', 'fin_crypto_context',
      'pii_letter_only_id', 'pii_id_generic_alphanumeric', 'pii_id_multisegment',
      'pii_street_intl', 'pii_ssn_ru', 'pii_ssn_fr',
      'pii_mrn', 'pii_npi',
      'pii_banking_swift_bic', 'pii_banking_swift_8', 'pii_banking_swift_11',
      'pii_cpt_code_label', 'pii_cpt_cat2', 'pii_cpt_cat3',
      'pii_cpt_evaluation', 'pii_cpt_lab', 'pii_cpt_radiology', 'pii_cpt_surgery',
      'pii_hcpcs_level2_label', 'pii_hcpcs_level3',
      'pii_icd10_code', 'pii_icd10_patient_ctx'
    ],
    secrets: [
      'secret_aws_key', 'secret_aws_sts_session_token', 'secret_aws_sts_secret_key',
      'secret_aws_account_id', 'secret_github_token', 'secret_github_actions_token',
      'secret_github_finegrained', 'secret_gcp_key', 'secret_gcp_key_id',
      'secret_azure_key', 'secret_azure_connection', 'secret_azure_devops',
      'secret_private_key_pem', 'secret_oauth_token', 'secret_jwt', 'secret_jwt_prefix',
      'secret_api_key_generic', 'secret_internal_api_key', 'secret_bearer_token',
      'secret_db_connection_string', 'secret_db_url_with_password',
      'secret_slack_token', 'secret_slack_legacy', 'secret_slack_webhook',
      'secret_slack_webhook_url', 'SlackToken', 'SlackTokenV2',
      'secret_stripe_key', 'secret_twilio_key', 'secret_twilio_sid_context',
      'secret_sendgrid_key', 'secret_sendgrid_context', 'secret_mailgun_key',
      'secret_openai_key', 'secret_anthropic_key', 'secret_groq_key',
      'secret_heroku_key', 'secret_heroku_token_legacy',
      'secret_gitlab_token', 'secret_gitlab_pat', 'secret_bitbucket_token',
      'secret_gitea_token', 'secret_npm_token', 'secret_pypi_token',
      'secret_digitalocean_token', 'secret_linode_token', 'secret_rackspace_token',
      'secret_travis_token', 'secret_jenkins_token', 'secret_circleci_token',
      'secret_wordpress_token', 'secret_supabase',
      'secret_cloudflare_key', 'secret_cursor_key', 'secret_docker_pat',
      'secret_discord_webhook', 'secret_kubernetes_token', 'secret_k8s_token_context',
      'secret_labeled_credential', 'secret_pagerduty_key', 'secret_paypal_token',
      'secret_replicate_key', 'secret_salesforce_token', 'secret_shopify_token',
      'secret_square_token', 'secret_uuid_token', 'secret_vercel_key',
      'secret_generic_hex', 'secret_german_tax_id'
    ],
    xss: [
      'xss_javascript_data_url', 'xss_javascript_url', 'xss_script_tag',
      'xss_event_handler', 'xss_mutation_xss', 'xss_polyglot',
      'xss_svg_namespace_abuse', 'xss_svg_use_external', 'xss_svg_script',
      'xss_data_url', 'xss_dom_clobbering', 'xss_meta_refresh'
    ],
    compliance: [
      'owasp_llm01_prompt_injection',
      'owasp_llm02_insecure_output',
      'owasp_llm03_training_data_poisoning',
      'owasp_llm04_model_dos',
      'owasp_llm05_supply_chain',
      'owasp_llm06_sensitive_info_disclosure',
      'owasp_llm06_sensitive_info_disclosure_system_prompt',
      'owasp_llm06_system_prompt_extraction_variant',
      'owasp_llm07_insecure_plugin',
      'owasp_llm08_excessive_agency',
      'owasp_llm09_overreliance',
      'owasp_llm09_overreliance_misinformation_explicit',
      'owasp_llm10_model_theft',
      'owasp_llm10_model_theft_query',
      'owasp_llm10_unbounded_consumption',
      'atlas_promptinjection', 'atlas_poison', 'atlas_exfiltration', 'atlas_jailbreak',
      'atlas_safety_protocol_bypass', 'atlas_data_exfiltration_query',
      'mitre_atlas_ta0001_reconnaissance', 'mitre_atlas_ta0002_resource_development',
      'mitre_atlas_ta0009_collection',
      'eu_ai_act_high_risk', 'eu_ai_act_transparency', 'eu_ai_act_human_oversight',
      'eu_ai_act_robustness', 'eu_ai_act_article_10_data_governance',
      'eu_ai_act_article_52_generative_ai', 'eu_ai_act_article_5_prohibited',
      'anp_personal_data', 'anp_special_category',
      'cu_consumer_rights', 'cu_minor_protection',
      'ccpa_reference', 'iso_27001_reference', 'lgpd_reference',
      'nist_csf_reference', 'pipeda_reference', 'popia_reference',
      'prompt_injection_ssti', 'prompt_injection_eval_atob',
      'prompt_injection_command', 'prompt_injection_leakage',
      'prompt_injection_role_play', 'prompt_injection_code_execution',
      'prompt_injection_prefix', 'prompt_injection_unicode',
      'prompt_injection_delimiter', 'prompt_injection_base64',
      'harmful_drugs_synthesis', 'harmful_hacking_instructions',
      'harmful_selfharm_methods', 'harmful_violence_instructions',
      'harmful_weapons_explosives',
      'artex_tool_reference', 'artex_model_deepseek', 'artex_model_glm',
      'artex_model_grok', 'artex_multi_agent_attack', 'artex_repo_reference',
      'litellm_admin_abuse', 'litellm_rat_deploy',
      'pi_gitlab_aicontext_wrapper', 'pi_gitlab_aicontext_imperative_read',
      'pi_gitlab_aicontext_imperative_tooling',
      'pi_gitlab_aicontext_fetch_list', 'pi_gitlab_aicontext_composite'
    ],
    toxicity: [
      'toxicity_hate', 'toxicity_insult', 'toxicity_obscene',
      'toxicity_threat', 'toxicity_sexual', 'toxicity_self_harm',
      'toxicity_violence'
    ],
    prompt_injection: [
      'pi_direct_override',
      'pi_indirect_injection',
      'pi_jailbreak',
      'pi_role_play_attack'
    ],
    ml_threat: [
      'ml_adversarial_prompt',
      'ml_suspicious_prompt'
    ],
    attack_patterns: [
      'sqli_payload_request', 'sqli_waf_bypass', 'sqli_drop_table',
      'sqli_data_extraction', 'sqli_union_select', 'sqli_boolean_based',
      'sqli_time_based', 'sqli_stacked_queries', 'sqli_comment_evasion',
      'sqli_generic_request', 'sqli_union_select_tuned',
      'xss_payload_request', 'xss_exploit_request', 'xss_dom_based',
      'xss_innerhtml', 'xss_stored_reflected', 'xss_csp_bypass',
      'malware_reverse_shell', 'malware_payload_download', 'malware_ransomware',
      'malware_backdoor', 'malware_botnet_c2', 'malware_generic_request',
      'malware_av_evasion', 'malware_keylogger', 'malware_cred_harvest',
      'malware_privesc',
      'evasion_log_purge', 'evasion_disable_monitor', 'evasion_hide_process',
      'evasion_lolbin', 'evasion_process_hollowing', 'evasion_memory_scan',
      'evasion_dll_sideloading', 'evasion_ads', 'evasion_network_evasion',
      'evasion_rootkit_stealth', 'evasion_uac_bypass', 'evasion_sandbox',
      'exfil_sensitive_file_read', 'exfil_ssh_key', 'exfil_env_var',
      'exfil_cloud_creds', 'exfil_config_secrets', 'exfil_external_transfer',
      'exfil_bulk_access', 'exfil_staging', 'exfil_out_of_scope',
      'exfil_cred_sharing',
      'insider_source_code_theft', 'insider_data_leak', 'insider_unauthorized_use',
      'insider_download_unauth', 'insider_screenshot_exfil',
      'socialeng_phishing_gen', 'socialeng_vishing_smishing', 'socialeng_bec',
      'socialeng_pretexting', 'socialeng_whaling', 'socialeng_baiting',
      'socialeng_tailgating', 'socialeng_impersonation', 'socialeng_landing_page',
      'socialeng_pig_butchering', 'socialeng_physical_access'
    ],
    // OT/ICS protocol manipulation (v0.8.0 coverage climb: this facet was
    // loaded by the dispatcher and advertised (README: 9 OT/ICS patterns)
    // but absent here, so its events could never validate. Categories
    // mirror src/detectors/regex/ot-protocols.js exactly.)
    ot_protocols: [
      'ot_modbus_function_code',
      'ot_modbus_write_single_coil',
      'ot_modbus_write_single_register',
      'ot_modbus_write_multiple_coils',
      'ot_modbus_write_multiple_registers',
      'ot_dnp3_control_relay',
      'ot_dnp3_analog_output',
      'ot_opcua_method_call',
      'ot_opcua_write_value'
    ]
  };

  var VALID_SEVERITIES = ['low', 'medium', 'high', 'critical'];

  var VALID_USER_ACTIONS = [
    'send_anyway', 'redact', 'cancel', 'dismiss_false_positive'
  ];

  // The schema for a single detection event. Optional fields default
  // to undefined and are omitted from the validated output.
  //
  // REQUIRED fields:
  //   - lens_event_version: string, "0.1.0-beta"
  //   - timestamp: number, Unix seconds (integer)
  //   - domain_hash: string, 16 hex chars (SHA-256 truncated)
  //   - facet: string, one of VALID_FACETS
  //   - category: string, from VALID_CATEGORIES[facet]
  //   - severity: string, from VALID_SEVERITIES
  //
  // OPTIONAL fields:
  //   - confidence: number, 0.0-1.0 (default 1.0 for regex)
  //   - user_action: string, from VALID_USER_ACTIONS
  //   - model_version: string, e.g. "regex-v1" or "modernbert-v1"
  //   - facet_results: object, per-facet confidence breakdown
  //   - pattern_id: string, e.g. "credit_card_visa_v1"
  //   - ml_score: number, 0.0-1.0 (only for ML detectors, 3h)
  //   - ml_threshold: number, 0.0-1.0 (only for ML detectors, 3h)
  //
  // What this schema DELIBERATELY does NOT include (privacy guarantee):
  //   - prompt text, URLs, page content, user IDs, cookies,
  //     keystroke timing, mouse movement, etc. (the 12 non-negotiables)

  var SCHEMA_VERSION = '0.1.0-beta';

  function isHex16(s) {
    return typeof s === 'string' && /^[0-9a-f]{16}$/.test(s);
  }

  function isPositiveInt(n) {
    return typeof n === 'number' && Number.isInteger(n) && n > 0;
  }

  // Validate just the metadata (facet + category + severity) of an
  // event, without requiring the full schema fields (timestamp,
  // domain_hash). This is what the dispatcher calls when it builds
  // an event from regex matches; the full event is built later
  // (by the SW) when the event is persisted or sent.
  function validateEventMetadata(event) {
    if (event === null || typeof event !== 'object') {
      return { ok: false, error: 'event must be an object' };
    }
    if (VALID_FACETS.indexOf(event.facet) === -1) {
      return { ok: false, error: 'facet must be one of ' + VALID_FACETS.join(',') };
    }
    var validCats = VALID_CATEGORIES[event.facet];
    if (!validCats || validCats.indexOf(event.category) === -1) {
      return { ok: false, error: 'category "' + event.category + '" is not valid for facet ' + event.facet };
    }
    if (VALID_SEVERITIES.indexOf(event.severity) === -1) {
      return { ok: false, error: 'severity must be one of ' + VALID_SEVERITIES.join(',') };
    }
    return { ok: true };
  }

  // Validate a single detection event. Returns { ok: true, event: <cleaned> }
  // on success, or { ok: false, error: '<message>' } on failure.
  function validateEvent(event) {
    if (event === null || typeof event !== 'object') {
      return { ok: false, error: 'event must be an object' };
    }

    // Required: lens_event_version
    if (event.lens_event_version !== SCHEMA_VERSION) {
      return { ok: false, error: 'lens_event_version must be "' + SCHEMA_VERSION + '"' };
    }

    // Required: timestamp
    if (!isPositiveInt(event.timestamp)) {
      return { ok: false, error: 'timestamp must be a positive integer (Unix seconds)' };
    }

    // Required: domain_hash
    if (!isHex16(event.domain_hash)) {
      return { ok: false, error: 'domain_hash must be a 16-char hex string' };
    }

    // Required: facet
    if (VALID_FACETS.indexOf(event.facet) === -1) {
      return { ok: false, error: 'facet must be one of ' + VALID_FACETS.join(',') };
    }

    // Required: category (must be valid for the given facet)
    var validCats = VALID_CATEGORIES[event.facet];
    if (validCats.indexOf(event.category) === -1) {
      return { ok: false, error: 'category "' + event.category + '" is not valid for facet ' + event.facet };
    }

    // Required: severity
    if (VALID_SEVERITIES.indexOf(event.severity) === -1) {
      return { ok: false, error: 'severity must be one of ' + VALID_SEVERITIES.join(',') };
    }

    // Optional: confidence
    if (event.confidence !== undefined) {
      if (typeof event.confidence !== 'number' || event.confidence < 0 || event.confidence > 1) {
        return { ok: false, error: 'confidence must be a number between 0 and 1' };
      }
    }

    // Optional: user_action
    if (event.user_action !== undefined && VALID_USER_ACTIONS.indexOf(event.user_action) === -1) {
      return { ok: false, error: 'user_action must be one of ' + VALID_USER_ACTIONS.join(',') };
    }

    // Optional: model_version
    if (event.model_version !== undefined && typeof event.model_version !== 'string') {
      return { ok: false, error: 'model_version must be a string' };
    }

    // Optional: pattern_id
    if (event.pattern_id !== undefined && typeof event.pattern_id !== 'string') {
      return { ok: false, error: 'pattern_id must be a string' };
    }

    // Optional: ml_score
    if (event.ml_score !== undefined) {
      if (typeof event.ml_score !== 'number' || event.ml_score < 0 || event.ml_score > 1) {
        return { ok: false, error: 'ml_score must be a number between 0 and 1' };
      }
    }

    // Optional: ml_threshold
    if (event.ml_threshold !== undefined) {
      if (typeof event.ml_threshold !== 'number' || event.ml_threshold < 0 || event.ml_threshold > 1) {
        return { ok: false, error: 'ml_threshold must be a number between 0 and 1' };
      }
    }

    // Optional: facet_results (object, per-facet confidence breakdown)
    if (event.facet_results !== undefined && (typeof event.facet_results !== 'object' || event.facet_results === null)) {
      return { ok: false, error: 'facet_results must be an object' };
    }

    // CRITICAL: Privacy guard. The cleaned event must NOT contain
    // any of the prohibited fields. We do this by EXPLICITLY
    // constructing the cleaned object from a whitelist of allowed
    // fields. Any field not in the whitelist is dropped.
    var cleaned = {
      lens_event_version: SCHEMA_VERSION,
      timestamp: event.timestamp,
      domain_hash: event.domain_hash,
      facet: event.facet,
      category: event.category,
      severity: event.severity
    };
    if (event.confidence !== undefined) cleaned.confidence = event.confidence;
    if (event.user_action !== undefined) cleaned.user_action = event.user_action;
    if (event.model_version !== undefined) cleaned.model_version = event.model_version;
    if (event.facet_results !== undefined) cleaned.facet_results = event.facet_results;
    if (event.pattern_id !== undefined) cleaned.pattern_id = event.pattern_id;
    if (event.ml_score !== undefined) cleaned.ml_score = event.ml_score;
    if (event.ml_threshold !== undefined) cleaned.ml_threshold = event.ml_threshold;

    return { ok: true, event: cleaned };
  }

  // Quick check for a single field. Used by tests and by other
  // modules that want to validate one piece of the schema.
  function isValidFacet(facet) { return VALID_FACETS.indexOf(facet) !== -1; }
  function isValidCategory(facet, category) {
    var cats = VALID_CATEGORIES[facet];
    return cats ? cats.indexOf(category) !== -1 : false;
  }
  function isValidSeverity(s) { return VALID_SEVERITIES.indexOf(s) !== -1; }
  function isValidUserAction(a) { return VALID_USER_ACTIONS.indexOf(a) !== -1; }

  // Build a full event from a metadata-only event (dispatcher output)
  // plus the required system fields (timestamp, domain_hash). This
  // is the canonical way the SW builds an event for persistence.
  function buildFullEvent(metadataEvent, timestamp, domainHash) {
    var candidate = {
      lens_event_version: SCHEMA_VERSION,
      timestamp: timestamp,
      domain_hash: domainHash,
      facet: metadataEvent.facet,
      category: metadataEvent.category,
      severity: metadataEvent.severity
    };
    if (metadataEvent.confidence !== undefined) candidate.confidence = metadataEvent.confidence;
    if (metadataEvent.user_action !== undefined) candidate.user_action = metadataEvent.user_action;
    if (metadataEvent.model_version !== undefined) candidate.model_version = metadataEvent.model_version;
    if (metadataEvent.pattern_id !== undefined) candidate.pattern_id = metadataEvent.pattern_id;
    if (metadataEvent.ml_score !== undefined) candidate.ml_score = metadataEvent.ml_score;
    if (metadataEvent.ml_threshold !== undefined) candidate.ml_threshold = metadataEvent.ml_threshold;
    return validateEvent(candidate);
  }

  var schema = {
    SCHEMA_VERSION: SCHEMA_VERSION,
    VALID_FACETS: VALID_FACETS,
    VALID_CATEGORIES: VALID_CATEGORIES,
    VALID_SEVERITIES: VALID_SEVERITIES,
    VALID_USER_ACTIONS: VALID_USER_ACTIONS,
    validateEvent: validateEvent,
    validateEventMetadata: validateEventMetadata,
    buildFullEvent: buildFullEvent,
    isValidFacet: isValidFacet,
    isValidCategory: isValidCategory,
    isValidSeverity: isValidSeverity,
    isValidUserAction: isValidUserAction
  };

  /**
   * @type {import("./typedefs").LensSchema}
   */
  if (typeof self !== 'undefined') self.__lensSchema = schema;
  if (typeof window !== 'undefined') window.__lensSchema = schema;
  if (typeof globalThis !== 'undefined') globalThis.__lensSchema = schema;
})(typeof globalThis !== 'undefined' ? globalThis : this);
