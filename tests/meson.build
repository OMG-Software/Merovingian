if get_option ('build_tests')
shell = find_program('sh')
  python = find_program('python3', 'python')
  wrapped_runtime_env = environment()
  wrapped_runtime_env.prepend(
    'LD_LIBRARY_PATH',
    meson.project_build_root() / 'subprojects' / 'curl-8.24.0' / 'dist' / 'usr' / 'local' / get_option('libdir'),
    separator: ':',
  )
  add_test_setup('wrappedruntime', env: wrapped_runtime_env, is_default: true)
  catch2_dep = dependency(
    'catch2',
    required: false,
    fallback: ['catch2', 'catch2_dep'],
    default_options: ['tests=false'],
  )

  test(
    'unit-test-registration',
    shell,
    args: [meson.project_source_root() / 'scripts' / 'check-unit-test-registration.sh', meson.project_source_root()],
  )

  # ADR-0593: a unit test never builds a runtime or drives the client-server stack.
  test(
    'unit-test-isolation',
    shell,
    args: [meson.project_source_root() / 'scripts' / 'check-unit-test-isolation.sh', meson.project_source_root()],
  )

  test(
    'unit-test-isolation-tooling',
    python,
    args: [meson.project_source_root() / 'tests' / 'tooling' / 'test_check_unit_test_isolation.py'],
  )

  test(
    'catch2-failure-report-tooling',
    python,
    args: [meson.project_source_root() / 'tests' / 'tooling' / 'test_catch2_failure_report.py'],
  )

  logger_filter_fixture = executable(
    'logger-filter-fixture',
    'tooling/logger_filter_fixture.cpp',
    include_directories: inc,
    dependencies: thread_dep,
    link_with: [observability_lib, platform_lib],
  )

  test(
    'logger-module-filter',
    python,
    args: [meson.project_source_root() / 'tests' / 'tooling' / 'test_logger_filter.py', logger_filter_fixture.full_path()],
    depends: logger_filter_fixture,
  )

  test(
    'ci-run-scope-tooling',
    python,
    args: [meson.project_source_root() / 'tests' / 'tooling' / 'test_ci_run_scope.py'],
  )

  test(
    'ci-runner-order-tooling',
    python,
    args: [meson.project_source_root() / 'tests' / 'tooling' / 'test_ci_runner_order.py'],
  )

  test(
    'ci-tiers-tooling',
    python,
    args: [meson.project_source_root() / 'tests' / 'tooling' / 'test_ci_tiers.py'],
  )

  test(
    'integration-shards-tooling',
    python,
    args: [meson.project_source_root() / 'tests' / 'tooling' / 'test_integration_shards.py'],
  )

  test(
    'fetch-netbsd-packages-tooling',
    python,
    args: [meson.project_source_root() / 'tests' / 'tooling' / 'test_fetch_netbsd_packages.py'],
  )

  test(
    'netbsd-package-cache-workflow-tooling',
    python,
    args: [meson.project_source_root() / 'tests' / 'tooling' / 'test_netbsd_package_cache_workflow.py'],
  )

  test(
    'changelog-format-tooling',
    python,
    args: [meson.project_source_root() / 'tests' / 'tooling' / 'test_changelog_format.py'],
  )

  test(
    'expected-skips-tooling',
    python,
    args: [meson.project_source_root() / 'tests' / 'tooling' / 'test_expected_skips.py'],
  )

  test(
    'password-hash-override-tooling',
    python,
    args: [meson.project_source_root() / 'tests' / 'tooling' / 'test_password_hash_override.py'],
  )

  test(
    'catch2-bdd-tests',
    shell,
    args: [meson.project_source_root() / 'scripts' / 'check-catch2-bdd-tests.sh', meson.project_source_root()],
  )

  test(
    'catch2-bdd-gate-tooling',
    python,
    args: [meson.project_source_root() / 'tests' / 'tooling' / 'test_check_catch2_bdd.py'],
  )

  test(
    'rewrite-merovingian-includes',
    python,
    args: [meson.project_source_root() / 'tests' / 'tooling' / 'test_rewrite_merovingian_includes.py'],
  )

  test(
    'release-workflow-tooling',
    python,
    args: [meson.project_source_root() / 'tests' / 'tooling' / 'test_release_workflow.py'],
  )

  test(
    'generate-sbom-tooling',
    python,
    args: [meson.project_source_root() / 'tests' / 'tooling' / 'test_generate_sbom.py'],
  )

  test(
    'dependency-advisory-tooling',
    python,
    args: [meson.project_source_root() / 'tests' / 'tooling' / 'test_check_dependency_advisories.py'],
  )

  test(
    'stage-release-tarball-tooling',
    python,
    args: [meson.project_source_root() / 'tests' / 'tooling' / 'test_stage_release_tarball.py'],
  )

  test(
    'secret-file-recipes-tooling',
    python,
    args: [meson.project_source_root() / 'tests' / 'tooling' / 'test_secret_file_recipes.py'],
  )

  test(
    'shipped-doc-links-tooling',
    python,
    args: [meson.project_source_root() / 'tests' / 'tooling' / 'test_shipped_doc_links.py'],
  )

  test(
    'packages-workflow-tooling',
    python,
    args: [meson.project_source_root() / 'tests' / 'tooling' / 'test_packages_workflow.py'],
  )

  test(
    'workflow-action-pinning-tooling',
    python,
    args: [meson.project_source_root() / 'tests' / 'tooling' / 'test_workflow_action_pinning.py'],
  )

  test(
    'workflow-pip-locking-tooling',
    python,
    args: [meson.project_source_root() / 'tests' / 'tooling' / 'test_workflow_pip_locking.py'],
  )

  test(
    'systemd-unit-tooling',
    python,
    args: [meson.project_source_root() / 'tests' / 'tooling' / 'test_systemd_unit.py'],
  )

  test(
    'livekit-companion-tooling',
    python,
    args: [meson.project_source_root() / 'tests' / 'tooling' / 'test_livekit_companion.py'],
  )

  test(
    'line-endings-tooling',
    python,
    args: [meson.project_source_root() / 'tests' / 'tooling' / 'test_line_endings.py'],
  )

  test(
    'sonarcloud-config-tooling',
    python,
    args: [meson.project_source_root() / 'tests' / 'tooling' / 'test_sonarcloud_config.py'],
  )

  test(
    'outbound-answer-trust-tooling',
    python,
    args: [meson.project_source_root() / 'tests' / 'tooling' / 'test_outbound_answer_trust.py'],
  )

  test(
    'page-text-member-initialiser-tooling',
    python,
    args: [meson.project_source_root() / 'tests' / 'tooling' / 'test_page_text_member_initialisers.py'],
  )

  test(
    'startup-hardening-gate-tooling',
    python,
    args: [meson.project_source_root() / 'tests' / 'tooling' / 'test_startup_hardening_gate.py'],
    # Several cases wait out the gate's own timeout on purpose.
    timeout: 90,
  )

  # No shipped executable may name the old hardening opt-out, and only the test
  # executables may leave their process unhardened (CASA 6.2.1, ADR-0884).
  hardening_opt_out_targets = [server_exe, federation_worker_exe]
  hardening_opt_out_targets += thumbnail_worker_exe
  hardening_opt_out_args = [meson.project_source_root() / 'tests' / 'tooling' / 'test_hardening_opt_out.py']
  foreach shipped : hardening_opt_out_targets
    hardening_opt_out_args += shipped.full_path()
  endforeach
  test(
    'hardening-opt-out-tooling',
    python,
    args: hardening_opt_out_args,
    depends: hardening_opt_out_targets,
  )

  test(
    'check-elf-hardening-tooling',
    python,
    args: [meson.project_source_root() / 'tests' / 'tooling' / 'test_check_elf_hardening.py'],
  )

  test(
    'complement-image-tooling',
    python,
    args: [meson.project_source_root() / 'tests' / 'tooling' / 'test_complement_image.py', server_exe.full_path()],
    depends: server_exe,
  )

  test(
    'complement-summary-tooling',
    python,
    args: [meson.project_source_root() / 'tests' / 'tooling' / 'test_complement_summary.py'],
  )

  test(
    'complement-evidence-tooling',
    python,
    args: [meson.project_source_root() / 'tests' / 'tooling' / 'test_complement_evidence.py'],
  )

  test(
    'run-complement-tooling',
    python,
    args: [meson.project_source_root() / 'tests' / 'tooling' / 'test_run_complement.py'],
    timeout: 120,
  )

  test(
    'example-config-tooling',
    python,
    args: [meson.project_source_root() / 'tests' / 'tooling' / 'test_example_config.py'],
  )

  test(
    'ci-workflow-tooling',
    python,
    args: [meson.project_source_root() / 'tests' / 'tooling' / 'test_ci_workflow.py'],
  )

  test(
    'coverage-workflow-tooling',
    python,
    args: [meson.project_source_root() / 'tests' / 'tooling' / 'test_coverage_workflow.py'],
  )

  test(
    'dependency-wrap-tooling',
    python,
    args: [meson.project_source_root() / 'tests' / 'tooling' / 'test_dependency_wraps.py'],
  )

  test(
    'build-vm-tooling',
    python,
    args: [meson.project_source_root() / 'tests' / 'tooling' / 'test_build_vm.py'],
  )

  test(
    'security-workflow-tooling',
    python,
    args: [meson.project_source_root() / 'tests' / 'tooling' / 'test_security_workflows.py'],
  )

  test(
    'codeql-sarif-filter-tooling',
    python,
    args: [meson.project_source_root() / 'tests' / 'tooling' / 'test_codeql_sarif_filter.py'],
  )

  test(
    'docs-site-tooling',
    python,
    args: [meson.project_source_root() / 'tests' / 'tooling' / 'test_docs_site.py'],
  )

  test(
    'casa-requirements-tooling',
    python,
    args: [meson.project_source_root() / 'tests' / 'tooling' / 'test_casa_requirements.py'],
  )

  test(
    'include-order-tooling',
    python,
    args: [meson.project_source_root() / 'tests' / 'tooling' / 'test_include_order.py'],
  )

  test(
    'hook-tooling',
    python,
    args: [meson.project_source_root() / 'tests' / 'tooling' / 'test_hooks.py'],
  )

  test(
    'reject-unsafe-tooling',
    python,
    args: [meson.project_source_root() / 'tests' / 'tooling' / 'test_reject_unsafe.py'],
  )

  test(
    'live-integration-tooling',
    python,
    args: [meson.project_source_root() / 'tests' / 'tooling' / 'test_live_integration_registration.py'],
  )

  # Nearly every scenario registers and logs in users, and Argon2id at the production cost was most of these
  # binaries' CPU time. This sends their calls to tests/support/RealPasswordHashCost.cpp, which refuses any other
  # cost and then hashes at the minimum. Nothing outside these three executables gets it (ADR-0510).
  password_hash_cost_link_args = ['-Wl,--wrap=crypto_pwhash_str']

  unit_tests = executable(
    'merovingian-unit-tests',
    sources: files(
      'unit/test_main.cpp',
      'support/UnhardenedTestProcess.cpp',
      'support/RealPasswordHashCost.cpp',
      'support/PasswordHashPause.cpp',
      'unit/test_password_hash_cost.cpp',
      'unit/test_master_key_support.cpp',
      'unit/test_redaction_validity.cpp',
      'unit/test_room_alias_table.cpp',
      'unit/test_forward_extremity_table.cpp',
      'unit/test_resolved_state_memo.cpp',
      'unit/test_room_power.cpp',
      'unit/test_stored_room_version.cpp',
      'unit/test_account_presence_tracker.cpp',
      'unit/test_appservice_client.cpp',
      'unit/test_appservice_ephemeral.cpp',
      'unit/test_periodic_job.cpp',
      'unit/test_appservice_masquerade_token.cpp',
      'unit/test_appservice_registration.cpp',
      'unit/test_member_join_sender.cpp',
      'unit/test_auth.cpp',
      'unit/test_auth_session.cpp',
      'unit/test_audit_filter.cpp',
      'unit/test_audit_rate_gate.cpp',
      'unit/test_failure_window_table.cpp',
      'unit/test_canonicaljson_limits.cpp',
      'unit/test_canonicaljson_serialized_json.cpp',
      'unit/test_client_server.cpp',
      'unit/test_login_token_store.cpp',
      'unit/test_config_login_token.cpp',
      'unit/test_config_admin_listener.cpp',
      'unit/test_admin_step_up_table.cpp',
      'unit/test_admin_totp_row_text.cpp',
      'unit/test_config_defaults.cpp',
      'unit/test_config_email.cpp',
      'unit/test_token_lifetime_policy.cpp',
      'unit/test_config_login_throttle.cpp',
      'unit/test_config_operational_limits.cpp',
      'unit/test_configurable_client_limits.cpp',
      'unit/test_sliding_sync_retained_size.cpp',
      'unit/test_sticky_selection.cpp',
      'unit/test_extension_scope.cpp',
      'unit/test_snapshot_reader_pool.cpp',
      'unit/test_sqlite_room_reader.cpp',
      'unit/test_sqlite_change_feed.cpp',
      'unit/test_sliding_sync_connection_table.cpp',
      'unit/test_sliding_sync_connection_limits.cpp',
      'unit/test_sliding_sync_request_lookups.cpp',
      'unit/test_sliding_sync_sort_keys.cpp',
      'unit/test_configurable_federation_limits.cpp',
      'unit/test_configurable_http_limits.cpp',
      'unit/test_config_media_timeout.cpp',
      'unit/test_config_media_clamd.cpp',
      'unit/test_config_federation_join.cpp',
      'unit/test_config_private_range_allowlist.cpp',
      'unit/test_config_appservice_cleartext_hosts.cpp',
      'unit/test_config_open_registration.cpp',
      'unit/test_config_password_policy.cpp',
      'unit/test_config_presence.cpp',
      'unit/test_config_password_hashing.cpp',
      'unit/test_sync_stream_ceiling.cpp',
      'unit/test_config_client_rate_limits.cpp',
      'unit/test_config_log_modules.cpp',
      'unit/test_config_oauth.cpp',
      'unit/test_config_sso.cpp',
      'unit/test_config_identity_server.cpp',
      'unit/test_config_turn_uris.cpp',
      'unit/test_config_turn_ttl.cpp',
      'unit/test_config_push_gateway_hosts.cpp',
      'unit/test_config_rtc.cpp',
      'unit/test_config_delayed_events.cpp',
      'unit/test_config_sticky_events.cpp',
      'unit/test_sticky_event.cpp',
      'unit/test_identity_bind_domains.cpp',
      'unit/test_config_parser.cpp',
      'unit/test_config_reload_plan.cpp',
      'unit/test_config_reload_policy.cpp',
      'unit/test_crypto.cpp',
      'unit/test_crypto_livekit_token.cpp',
      'unit/test_crypto_oauth_client_id.cpp',
      'unit/test_crypto_token_key_cache.cpp',
      'unit/test_crypto_totp.cpp',
      'unit/test_database_backend_config.cpp',
      'unit/test_database_connection_pool.cpp',
      'unit/test_postgresql_security_policy.cpp',
      'unit/test_file_creation_defaults.cpp',
      'unit/test_sqlite_security_policy.cpp',
      'unit/test_database_security_boundaries.cpp',
      'unit/test_observability_bounded_text.cpp',
      'unit/test_database_persistence.cpp',
      'unit/test_database_oauth_store.cpp',
      'unit/test_delayed_event_store.cpp',
      'unit/test_delayed_event_table.cpp',
      'unit/test_livekit_delegation_store.cpp',
      'unit/test_livekit_delegation_table.cpp',
      'unit/test_registration_token_store.cpp',
      'unit/test_registration_token_table.cpp',
      'unit/test_sticky_event_store.cpp',
      'unit/test_sticky_event_table.cpp',
      'unit/test_sticky_event_view.cpp',
      'unit/test_state_event_rendering.cpp',
      'unit/test_http_response_write.cpp',
      'unit/test_answer_memory.cpp',
      'unit/test_sticky_event_recording.cpp',
      'unit/test_media_reservation_sweep.cpp',
      'unit/test_credential_tables.cpp',
      'unit/test_bundled_aggregations.cpp',
      'unit/test_sliding_sync_aggregations.cpp',
      'unit/test_event_table.cpp',
      'unit/test_event_table_latest_timestamp.cpp',
      'unit/test_local_room_index.cpp',
      'unit/test_join_batch_persistence.cpp',
      'unit/test_room_position_index.cpp',
      'unit/test_state_index.cpp',
      'unit/test_state_change_log.cpp',
      'unit/test_resolved_state.cpp',
      'unit/test_state_groups.cpp',
      'unit/test_state_group_tables.cpp',
      'unit/test_reload_room_state_groups.cpp',
      'unit/test_worker_room_snapshot_fill.cpp',
      'unit/test_worker_database_config.cpp',
      'unit/test_worker_snapshot_service.cpp',
      'unit/test_store_read_guard.cpp',
      'unit/test_room_reload_coalescer.cpp',
      'unit/test_room_reload_thread.cpp',
      'unit/test_state_bookkeeping.cpp',
      'unit/test_state_repair.cpp',
      'unit/test_asserted_state_groups.cpp',
      'unit/test_store_event_choke_point.cpp',
      'unit/test_dispatch_worker.cpp',
      'unit/test_event.cpp',
      'unit/test_auth_chain_facts.cpp',
      'unit/test_federation_event_query.cpp',
      'unit/test_federation_state_at_event.cpp',
      'unit/test_federation_inbound_request.cpp',
      'unit/test_event_auth_rejected_fallback.cpp',
      'unit/test_remote_timestamp_event.cpp',
      'unit/test_restricted_join_resident.cpp',
      'unit/test_send_join_answer.cpp',
      'unit/test_send_join_dependencies.cpp',
      'unit/test_send_join_plan_cache.cpp',
      'unit/test_federation_invite_join.cpp',
      'unit/test_federation_key_query.cpp',
      'unit/test_federation_key_signatures.cpp',
      'unit/test_federation_membership_endpoints.cpp',
      'unit/test_federation_security.cpp',
      'unit/test_federation_denied_ranges.cpp',
      'unit/test_federation_private_range_allowlist.cpp',
      'unit/test_cached_server_discovery_bounds.cpp',
      'unit/test_server_discovery_redirects.cpp',
      'unit/test_third_party_invite_parsing.cpp',
      'unit/test_mutual_rooms_token.cpp',
      'unit/test_server_discovery_system_resolver.cpp',
      'unit/test_outbound_discovery_cache.cpp',
      'unit/test_remote_key_read_through.cpp',
      'unit/test_remote_old_verify_keys.cpp',
      'unit/test_federation_edu_idempotence.cpp',
      'unit/test_federation_remote_device_list_cache.cpp',
      'unit/test_federation_server_acl.cpp',
      'unit/test_federation_server_acl_limits.cpp',
      'unit/test_federation_tls_origin.cpp',
      'unit/test_federation_transactions.cpp',
      'unit/test_security_audit_auth_4.cpp',
      'unit/test_security_audit_fed_6_8_11.cpp',
      'unit/test_security_issues_460_463.cpp',
      'unit/test_file_descriptor.cpp',
      'unit/test_file_metadata.cpp',
      'unit/test_secure_secret_loading.cpp',
      'unit/test_livekit_names.cpp',
      'unit/test_livekit_room_service.cpp',
      'unit/test_turn_shared_secret.cpp',
      'unit/test_elf_probe.cpp',
      'unit/test_email.cpp',
      'unit/test_seccomp_hardening.cpp',
      'unit/test_worker_landlock.cpp',
      'unit/test_worker_hardening_threads.cpp',
      'unit/test_signal_hardening.cpp',
      'unit/test_logger_writers.cpp',
      'unit/test_log_file_sink.cpp',
      'unit/test_hardening_self_check.cpp',
      'unit/test_homeserver_vertical_slice.cpp',
      'unit/test_session_table.cpp',
      'unit/test_audit_retention_config.cpp',
      'unit/test_database_room_indexes.cpp',
      'unit/test_http_connection_guard.cpp',
      'unit/test_http_connection_limiter.cpp',
      'unit/test_http_in_flight_budget.cpp',
      'unit/test_http_keep_alive.cpp',
      'unit/test_http_rate_limit.cpp',
      'unit/test_http_rate_limit_tiers.cpp',
      'unit/test_security_audit_db_4.cpp',
      'unit/test_security_audit_iso_7.cpp',
      'unit/test_push_gateway_circuit_breaker.cpp',
      'unit/test_push_gateway_in_flight_limiter.cpp',
      'unit/test_media_thumbnail_cache.cpp',
      'unit/test_security_audit_fed_10_shards.cpp',
      'unit/test_security_audit_log_controls.cpp',
      'unit/test_security_audit_outbound.cpp',
      'unit/test_http_request.cpp',
      'unit/test_http_response_head.cpp',
      'unit/test_core_form_fields.cpp',
      'unit/test_core_host_cookie.cpp',
      'unit/test_core_parse_memory_gate.cpp',
      'unit/test_core_request_cookies.cpp',
      'unit/test_oauth_client_metadata.cpp',
      'unit/test_oauth_hand_off_allowlist.cpp',
      'unit/test_legacy_auth_policy.cpp',
      'unit/test_oauth_hand_off_redirect.cpp',
      'unit/test_oauth_authorization_code_store.cpp',
      'unit/test_oauth_authorization_pages.cpp',
      'unit/test_oauth_authorization_redirect.cpp',
      'unit/test_oauth_form_post_origin.cpp',
      'unit/test_oauth_page.cpp',
      'unit/test_oauth_page_response.cpp',
      'unit/test_oauth_account_pages.cpp',
      'unit/test_oauth_account_session_store.cpp',
      'unit/test_oauth_cross_signing_reset_approvals.cpp',
      'unit/test_oauth_device_authorisation_store.cpp',
      'unit/test_oauth_pending_authorisation_store.cpp',
      'unit/test_oauth_pkce.cpp',
      'unit/test_oauth_redirect_uri.cpp',
      'unit/test_oauth_scope.cpp',
      'unit/test_oauth_server_metadata.cpp',
      'unit/test_oauth_token_rules.cpp',
      'unit/test_oauth_user_code.cpp',
      'unit/test_http_request_limits.cpp',
      'unit/test_inbound_ingestion.cpp',
      'unit/test_join_routing.cpp',
      'unit/test_key_api.cpp',
      'unit/test_log_severity_routing.cpp',
      'unit/test_homeserver_runtime_move.cpp',
      'unit/test_local_database_scope.cpp',
      'unit/test_media_clamd.cpp',
      'unit/test_media_decoder_hardening.cpp',
      'unit/test_media_repository.cpp',
      'unit/test_media_blob_lifecycle.cpp',
      'unit/test_media_blob_store.cpp',
      'unit/test_policy_decision_cache.cpp',
      'unit/test_push_batch_admission.cpp',
      'unit/test_push_waiting_line.cpp',
      'unit/test_profile_change_windows.cpp',
      'unit/test_push_recipient_rules_cache.cpp',
      'unit/test_media_upload_notifier.cpp',
      'unit/test_media_url_preview.cpp',
      'unit/test_media_security.cpp',
      'unit/test_media_thumbnailer.cpp',
      'unit/test_not_null.cpp',
      'unit/test_observability.cpp',
      'unit/test_outbound_client.cpp',
      'unit/test_outbound_transaction.cpp',
      'unit/test_query_params.cpp',
      'unit/test_rate_limit_wall_clock.cpp',
      'unit/test_request_lock.cpp',
      'unit/test_remote_key_cache.cpp',
      'unit/test_remote_key_resolver_worker_store.cpp',
      'unit/test_create_room_encryption_policy.cpp',
      'unit/test_review_regressions.cpp',
      'unit/test_room_state_revision_at_apply.cpp',
      'unit/test_receipt_thread_uniqueness.cpp',
      'unit/test_receipt_index.cpp',
      'unit/test_to_device_delivery_budget.cpp',
      'unit/test_announced_device_changes.cpp',
      'unit/test_sync_row_indexes.cpp',
      'unit/test_sync_filter_list_cap.cpp',
      'unit/test_unread_byte_budget.cpp',
      'unit/test_unread_uncharged_reads.cpp',
      'unit/test_server_acl_request_budget.cpp',
      'unit/test_room_encryption_policy.cpp',
      'unit/test_runtime_config.cpp',
      'unit/test_runtime_database.cpp',
      'unit/test_runtime_federation.cpp',
      'unit/test_runtime_hardening.cpp',
      'unit/test_test_only_process_hardening.cpp',
      'unit/test_runtime_listeners.cpp',
      'unit/test_runtime_signing_key_store.cpp',
      'unit/test_runtime_media.cpp',
      'unit/test_runtime_orphan_futures.cpp',
      'unit/test_copyable_mutex.cpp',
      'unit/test_correlation_scope.cpp',
      'unit/test_secret_buffer.cpp',
      'unit/test_bounded_parallel.cpp',
      'unit/test_shutdown_signal.cpp',
      'unit/test_state_resolution.cpp',
      'unit/test_state_resolution_auth_diff.cpp',
      'unit/test_state_resolution_work.cpp',
      'unit/test_stream_token.cpp',
      'unit/test_to_device_position.cpp',
      'unit/test_sliding_sync.cpp',
      'unit/test_sliding_sync_pos.cpp',
      'unit/test_sliding_sync_pos_binding.cpp',
      'unit/test_sliding_sync_to_device_pagination.cpp',
      'unit/test_to_device_numeric_order.cpp',
      'unit/test_sliding_sync_room_builder.cpp',
      'unit/test_sliding_sync_surfaces.cpp',
      'unit/test_sliding_sync_timeline_gap.cpp',
      'unit/test_library_versions.cpp',
      'unit/test_space_hierarchy.cpp',
      'unit/test_space_hierarchy_access.cpp',
      'unit/test_server_signing_key_lifecycle.cpp',
      'unit/test_device_list_delta.cpp',
      'unit/test_folded_substring.cpp',
      'unit/test_public_rooms.cpp',
      'unit/test_public_room_summary_cache.cpp',
      'unit/test_prepared_room_event_filter.cpp',
      'unit/test_search_room_index.cpp',
      'unit/test_search_context_reader.cpp',
      'unit/test_user_directory_search.cpp',
      'unit/test_sync_filter.cpp',
      'unit/test_type_pattern.cpp',
      'unit/test_unsigned_data.cpp',
      'unit/test_portable_semaphore.cpp',
      'unit/test_worker_ipc_limits.cpp',
      'unit/test_room_residency.cpp',
      'unit/test_receipt_content_builder.cpp',
      'unit/test_redaction_view.cpp',
      'unit/test_viewer_event_unsigned.cpp',
      'unit/test_invite_room_state.cpp',
      'unit/test_redaction_service.cpp',
      'unit/test_sync_history_visibility.cpp',
      'unit/test_sync_state_anchor.cpp',
      'unit/test_sync_notifier.cpp',
      'unit/test_parked_poll_registry.cpp',
      'unit/test_lazy_member_tracker.cpp',
      'unit/test_sync_pool_liveness.cpp',
      'unit/test_to_device_queue.cpp',
      'unit/test_to_device_sender_share.cpp',
      'unit/test_security_audit_run2_to_device.cpp',
      'unit/test_timeline_window.cpp',
      'unit/test_relations_page.cpp',
      'unit/test_room_page_walk.cpp',
  'unit/test_to_device_index.cpp',
      'unit/test_stored_invite_caps.cpp',
      'unit/test_remote_invite_shares.cpp',
      'unit/test_key_lookup_shares.cpp',
      'unit/test_unread_bounds.cpp',
      'unit/test_security_audit_run2_room_tags.cpp',
      'unit/test_security_audit_run2_key_claim_upload.cpp',
      'unit/test_fallback_key_single.cpp',
      'unit/test_device_caps.cpp',
      'unit/test_key_row_indexes.cpp',
      'unit/test_event_graph_rows.cpp',
      'unit/test_request_key_batches.cpp',
      'unit/test_stored_row_repair.cpp',
      'unit/test_federation_key_request_cost.cpp',
      'unit/test_dispatch_batch.cpp',
      'unit/test_dispatch_failing_share.cpp',
      'unit/test_dispatch_invites.cpp',
      'unit/test_dispatch_destinations.cpp',
      'unit/test_destination_domain.cpp',
      'unit/test_key_signature_index.cpp',
      'unit/test_persistent_store_copy.cpp',
      'unit/test_remote_media_fetch.cpp',
      'unit/test_remote_media_decision.cpp',
      'unit/test_sync_receipt_visibility.cpp',
      'unit/test_sync_room_access.cpp',
      'unit/test_tcp_acceptor.cpp',
      'unit/test_net_connection_parker.cpp',
      'unit/test_net_loopback_literal.cpp',
      'unit/test_thread_pool.cpp',
      'unit/test_trust_safety_policy.cpp',
      'unit/test_trust_safety_ignore_list.cpp',
      'unit/test_database_schema.cpp',
      'unit/test_homeserver_media_service.cpp',
      'unit/test_homeserver_recently_unreachable_servers.cpp',
      'unit/test_streamed_body.cpp',
      'unit/test_parked_response_budget.cpp',
      'unit/test_pending_response.cpp',
      'unit/test_password_reset_address.cpp',
      'unit/test_password_reset_sid.cpp',
      'unit/test_client_outbound_proxy.cpp',
      'unit/test_deferred_pdu_shares.cpp',
      'unit/test_pdu_recovery_ledger.cpp',
      'unit/test_pdu_recovery_permit.cpp',
      'unit/test_recovery_key_queue.cpp',
      'unit/test_recovery_key_scope.cpp',
      'unit/test_recovery_key_servers.cpp',
      'unit/test_federation_server_name.cpp',
      'unit/test_event_signer.cpp',
      'unit/test_ipc_framing.cpp',
      'unit/test_federation_proxy.cpp',
      'unit/test_federation_request_routing.cpp',
      'unit/test_ipc_federation_frames.cpp',
      'unit/test_ipc_worker_store_frames.cpp',
      'unit/test_federation_worker_args.cpp',
      'unit/test_federation_worker_ipc_key_fd.cpp',
      'unit/test_worker_table_load_profile.cpp',
      'unit/test_worker_relay_binding.cpp',
      'unit/test_worker_relay_frame.cpp',
      'unit/test_worker_supervisor.cpp',
      'unit/test_worker_event_loop.cpp',
      'unit/test_ipc_stream_cipher.cpp',
      'unit/test_identity_client.cpp',
      'unit/test_push_rules.cpp',
      'unit/test_default_push_ruleset.cpp',
      'unit/test_user_push_rules.cpp',
      'unit/test_push_retry_queue.cpp',
      'unit/test_push_badge_count.cpp',
      'unit/test_make_join_race_state.cpp',
      'unit/test_push_email_digest_queue.cpp',
      'unit/test_push_rule_unread_classifier.cpp',
      'unit/test_push_room_facts.cpp',
      'unit/test_push_gateway_client.cpp',
      'unit/test_push_pusher_store.cpp',
      'unit/test_openid_token_store.cpp',
      'unit/test_safety_report_index.cpp',
      'unit/test_policy_rule_commit.cpp',
      'unit/test_read_markers.cpp',
    ),
    include_directories: inc,
    # Test-only: lets test_worker_table_load_profile.cpp locate
    # migrations/*.sql in the source tree to cross-check them against the
    # C++ allowlist, the same -DMEROVINGIAN_TEST_* pattern used below for
    # locating sibling test binaries. Never defined for a production target.
    cpp_args: ['-DMEROVINGIAN_TEST_SOURCE_ROOT="' + meson.project_source_root() + '"'],
    link_args: password_hash_cost_link_args,
    dependencies: [catch2_dep, thread_dep, libsodium_dep, openssl_dep, libpq_dep, sqlite_dep, libcurl_dep, resolv_dep],
    link_with: [appservice_lib, auth_lib, canonicaljson_lib, core_lib, config_lib, crypto_lib, database_lib, email_lib, events_lib, federation_lib, federation_worker_lib, homeserver_lib, http_lib, identity_lib, ipc_lib, media_lib, net_lib, oauth_lib, observability_lib, platform_lib, push_lib, rooms_lib, sync_lib, trust_safety_lib],
  )

  test('unit-tests', unit_tests, timeout: 600)

  # The CI skip report must not capture the stdout the logger tests swap (ADR-0546).
  test(
    'catch-report-capture-tooling',
    python,
    args: [meson.project_source_root() / 'tests' / 'tooling' / 'test_catch_report_capture.py', unit_tests.full_path()],
    depends: unit_tests,
    timeout: 300,
  )

  # Linked without the override above, to see the cost the shipped server hashes at.
  password_cost_tests = executable(
    'merovingian-password-cost-tests',
    sources: files(
      'integration/test_main.cpp',
      'password_cost/test_production_password_cost.cpp',
    ),
    include_directories: inc,
    dependencies: [catch2_dep, thread_dep, libsodium_dep],
    # crypto_lib's master key reader needs platform_lib (the secret-file reader) and observability_lib (its log
    # line, ADR-0888). Neither links the cheap hash, so the cost this test sees is still the shipped one.
    link_with: [auth_lib, canonicaljson_lib, core_lib, crypto_lib, observability_lib, platform_lib],
  )

  test('password-cost-tests', password_cost_tests)

  # Replaces the global operator new to count allocations, so it is a binary of its own (ADR-0994).
  runtime_move_tests = executable(
    'merovingian-runtime-move-tests',
    sources: files(
      'integration/test_main.cpp',
      'runtime_move/test_runtime_move_allocations.cpp',
      'support/UnhardenedTestProcess.cpp',
    ),
    include_directories: inc,
    dependencies: [catch2_dep, thread_dep, libsodium_dep, openssl_dep, libpq_dep, sqlite_dep, libcurl_dep, resolv_dep],
    link_with: [appservice_lib, auth_lib, canonicaljson_lib, core_lib, config_lib, crypto_lib, database_lib, email_lib, events_lib, federation_lib, federation_worker_lib, homeserver_lib, http_lib, identity_lib, ipc_lib, media_lib, net_lib, oauth_lib, observability_lib, platform_lib, push_lib, rooms_lib, sync_lib, trust_safety_lib],
  )

  test('runtime-move-tests', runtime_move_tests)

  conformance_tests = executable(
    'merovingian-conformance-tests',
    sources: files(
      'conformance/test_main.cpp',
      'support/UnhardenedTestProcess.cpp',
      'support/RealPasswordHashCost.cpp',
      'support/PasswordHashPause.cpp',
      'conformance/test_account_data_conformance.cpp',
      'conformance/test_appservice_conformance.cpp',
      'conformance/test_appservice_assertion_conformance.cpp',
      'conformance/test_appservice_directory_conformance.cpp',
      'conformance/test_appservice_ping_conformance.cpp',
      'conformance/test_appservice_thirdparty_conformance.cpp',
      'conformance/test_appservice_timestamp_conformance.cpp',
      'conformance/test_canonicaljson_parser.cpp',
      'conformance/test_canonicaljson_serializer.cpp',
      'conformance/test_client_server_conformance.cpp',
      'conformance/test_oauth_metadata_conformance.cpp',
      'conformance/test_oauth_account_management_conformance.cpp',
      'conformance/test_oauth_authorization_conformance.cpp',
      'conformance/test_oauth_client_registration_conformance.cpp',
      'conformance/test_oauth_device_grant_conformance.cpp',
      'conformance/test_oauth_token_conformance.cpp',
      'conformance/test_oauth_legacy_api_conformance.cpp',
      'conformance/test_oauth_aware_clients_conformance.cpp',
      'conformance/test_open_registration_conformance.cpp',
      'conformance/test_account_lifecycle_conformance.cpp',
      'conformance/test_device_lifecycle_conformance.cpp',
      'conformance/test_content_repository_conformance.cpp',
      'conformance/test_token_expiry_conformance.cpp',
      'conformance/test_typing_conformance.cpp',
      'conformance/test_3pid_invite_conformance.cpp',
      'conformance/test_third_party_invite_exchange_conformance.cpp',
      'conformance/test_event_auth_rules.cpp',
      'conformance/test_event_depth_conformance.cpp',
      'conformance/test_event_auth_legacy_boundaries.cpp',
      'conformance/test_security_audit_evt_7.cpp',
      'conformance/test_security_audit_state_resolution.cpp',
      'conformance/test_event_graph_conformance.cpp',
      'conformance/test_event_relationships_conformance.cpp',
      'conformance/test_event_size_limits_conformance.cpp',
      'conformance/test_event_unsigned_conformance.cpp',
      'conformance/test_bundled_aggregations_conformance.cpp',
      'conformance/test_events.cpp',
      'conformance/test_federation_conformance.cpp',
      'conformance/test_federation_history_visibility_conformance.cpp',
      'conformance/test_federation_media_conformance.cpp',
      'conformance/test_federation_membership_receipt_conformance.cpp',
      'conformance/test_federation_invite_room_state_conformance.cpp',
      'conformance/test_federation_public_rooms_conformance.cpp',
      'conformance/test_federation_space_media_conformance.cpp',
      'conformance/test_federation_transaction_conformance.cpp',
      'conformance/test_admin_safety_policy_rules_conformance.cpp',
      'conformance/test_admin_safety_review_conformance.cpp',
      'conformance/test_outbound_delivery_conformance.cpp',
      'conformance/test_history_visibility_conformance.cpp',
      'conformance/test_room_pagination_conformance.cpp',
      'conformance/test_room_summary_conformance.cpp',
      'conformance/test_room_v12_creation_conformance.cpp',
      'conformance/test_room_upgrade_conformance.cpp',
      'conformance/test_sync_archive_conformance.cpp',
      'conformance/test_sync_state_conformance.cpp',
      'conformance/test_lazy_load_members_conformance.cpp',
      'conformance/test_sync_state_after_conformance.cpp',
      'conformance/test_identifier_grammar.cpp',
      'conformance/test_ignoring_users_conformance.cpp',
      'conformance/test_client_txn_scope_conformance.cpp',
      'conformance/test_key_backup_conformance.cpp',
      'conformance/test_key_upload_validation_conformance.cpp',
      'conformance/test_profile_unset_fields_conformance.cpp',
      'conformance/test_route_query_conformance.cpp',
      'conformance/test_key_publication_conformance.cpp',
      'conformance/test_livekit_token_conformance.cpp',
      'conformance/test_membership_projection_conformance.cpp',
      'conformance/test_pdu_format_conformance.cpp',
      'conformance/test_pdu_ingestion_conformance.cpp',
      'conformance/test_pdu_signature_conformance.cpp',
      'conformance/test_presence_conformance.cpp',
      'conformance/test_presence_sync_conformance.cpp',
      'conformance/test_push_notifications_conformance.cpp',
      'conformance/test_notifications_conformance.cpp',
      'conformance/test_push_rules_api_conformance.cpp',
      'conformance/test_redaction_conformance.cpp',
      'conformance/test_redaction_application_conformance.cpp',
      'conformance/test_redaction_federation_conformance.cpp',
      'conformance/test_restricted_join_conformance.cpp',
      'conformance/test_membership_admission_outcome_conformance.cpp',
      'conformance/test_send_join_answer_checks_conformance.cpp',
      'conformance/test_send_join_omit_members_conformance.cpp',
      'conformance/test_room_admin_gates_conformance.cpp',
      'conformance/test_room_api_run10_conformance.cpp',
      'conformance/test_encryption_put_conformance.cpp',
      'conformance/test_state_content_writers_conformance.cpp',
      'conformance/test_room_version_table_conformance.cpp',
      'conformance/test_read_markers_conformance.cpp',
      'conformance/test_profile_fields_conformance.cpp',
      'conformance/test_user_report_conformance.cpp',
      'conformance/test_password_reset_conformance.cpp',
      'conformance/test_profile_propagation_conformance.cpp',
      'conformance/test_receipt_conformance.cpp',
      'conformance/test_safety_report_conformance.cpp',
      'conformance/test_search_conformance.cpp',
      'conformance/test_server_discovery.cpp',
      'conformance/test_signing_json_conformance.cpp',
      'conformance/test_state_resolution_conformance.cpp',
      'conformance/test_sliding_sync_conformance.cpp',
      'conformance/test_sliding_sync_msc4186_conformance.cpp',
      'conformance/test_sync_filter_conformance.cpp',
      'conformance/test_sync_summary_conformance.cpp',
      'conformance/test_x_matrix_auth_parsing.cpp',
    ),
    include_directories: inc,
    link_args: password_hash_cost_link_args,
    dependencies: [catch2_dep, thread_dep, libsodium_dep, openssl_dep, libpq_dep, sqlite_dep, libcurl_dep, resolv_dep],
    link_with: [appservice_lib, auth_lib, canonicaljson_lib, core_lib, config_lib, crypto_lib, database_lib, email_lib, events_lib, federation_lib, homeserver_lib, http_lib, identity_lib, ipc_lib, media_lib, net_lib, oauth_lib, observability_lib, platform_lib, push_lib, rooms_lib, sync_lib, trust_safety_lib],
  )

  # Most scenarios start a server and log a user in, so this binary grows with every scenario. It reached
  # 600 seconds on a healthy Debian runner, still passing, with about five cases left; same headroom as
  # the integration tests.
  test('conformance-tests', conformance_tests, timeout: 900)

#The thumbnail integration test spawns the real sandboxed worker; pass its
#build - tree path when it was built(system image codecs available).
  thumbnail_test_args = []
  thumbnail_gate_test_args = []
  thumbnail_test_depends = []
  if thumbnail_worker_available
    thumbnail_test_args = ['-DMEROVINGIAN_TEST_THUMBNAIL_WORKER="' + thumbnail_worker_exe.full_path() + '"']
    thumbnail_test_depends += [thumbnail_worker_exe]
    if host_machine.system() != 'windows'
      thumbnail_gate_exe = executable(
        'merovingian-test-thumbnail-gate',
        'integration/thumbnail_gate_main.cpp',
        include_directories: inc,
        dependencies: [libsodium_dep],
        link_with: [core_lib],
        cpp_args: thumbnail_test_args,
        install: false,
      )
      thumbnail_gate_test_args = ['-DMEROVINGIAN_TEST_THUMBNAIL_GATE="' + thumbnail_gate_exe.full_path() + '"']
      thumbnail_test_depends += [thumbnail_gate_exe]
    endif
  endif

#The federation worker integration test spawns the real merovingian - fed - worker;
#pass its build - tree path so the test can locate the binary without relying on
#libexecdir installation.
  federation_worker_test_args = ['-DMEROVINGIAN_TEST_FEDERATION_WORKER="' + federation_worker_exe.full_path() + '"']

#The binary startup hardening test spawns the real merovingian - server to
#confirm that the seccomp filter allows all syscalls needed post - startup
#(rseq, membarrier, etc.) on every supported platform.
  server_test_args = ['-DMEROVINGIAN_TEST_SERVER_BINARY="' + server_exe.full_path() + '"']

  integration_tests = executable(
    'merovingian-integration-tests',
    sources: files(
      'integration/test_main.cpp',
      'support/UnhardenedTestProcess.cpp',
      'support/RealPasswordHashCost.cpp',
      'support/PasswordHashPause.cpp',
      'integration/test_appservice_delivery_flow.cpp',
      'integration/test_appservice_registration_flow.cpp',
      'integration/test_appservice_wave3_flow.cpp',
      'integration/test_appservice_thirdparty_flow.cpp',
      'integration/test_appservice_query_hooks_flow.cpp',
      'integration/test_client_outbound_proxy_flow.cpp',
      'integration/test_client_server_flow.cpp',
      'integration/test_config_password_hashing_flow.cpp',
      'integration/test_configurable_client_limits_flow.cpp',
      'integration/test_credential_tables_flow.cpp',
      'integration/test_deferred_pdu_wake_flow.cpp',
      'integration/test_email_push_flow.cpp',
      'integration/test_federation_invite_join_flow.cpp',
      'integration/test_federation_pdu_ingest_concurrency_flow.cpp',
      'integration/test_federation_runtime_callbacks_flow.cpp',
      'integration/test_health_probe_flow.cpp',
      'integration/test_federation_cross_signing_flow.cpp',
      'integration/test_homeserver_auth_service_flow.cpp',
      'integration/test_homeserver_error_paths_flow.cpp',
      'integration/test_homeserver_media_service_flow.cpp',
      'integration/test_homeserver_room_service_flow.cpp',
      'integration/test_homeserver_weakened_settings_log_flow.cpp',
      'integration/test_local_event_state_bookkeeping_flow.cpp',
      'integration/test_membership_acceptor_receipt_checks_flow.cpp',
      'integration/test_outbound_discovery_cache_flow.cpp',
      'integration/test_pdu_ingestion_auth_checks_flow.cpp',
      'integration/test_pdu_ingestion_state_groups_flow.cpp',
      'integration/test_remote_key_read_through_flow.cpp',
      'integration/test_remote_membership_device_lists_flow.cpp',
      'integration/test_restricted_join_resident_flow.cpp',
      'integration/test_scoped_federation_wakeups_flow.cpp',
      'integration/test_security_audit_auth_4_flow.cpp',
      'integration/test_security_audit_fed_10_shards_flow.cpp',
      'integration/test_security_audit_fed_6_8_11_flow.cpp',
      'integration/test_security_audit_m01_membership_auth_flow.cpp',
      'integration/test_security_audit_state_fallback_flow.cpp',
      'integration/test_pdu_ingest_commit_window_flow.cpp',
      'integration/test_received_event_bookkeeping_flow.cpp',
      'integration/test_send_join_answer_flow.cpp',
      'integration/test_send_join_snapshot_store_flow.cpp',
      'integration/test_space_hierarchy_federation_flow.cpp',
      'integration/test_remote_device_list_flow.cpp',
      'integration/test_remote_device_list_cache_flow.cpp',
      'integration/test_federation_inbound_flow.cpp',
      'integration/test_federation_outbound_flow.cpp',
      'integration/test_security_audit_outbound_flow.cpp',
      'integration/test_federation_server_acl_flow.cpp',
      'integration/test_federation_worker_flow.cpp',
      'integration/test_federation_worker_key_resolution_flow.cpp',
      'integration/test_outbound_pdu_transaction_flow.cpp',
      'integration/test_receipt_federation_flow.cpp',
      'integration/test_key_request_commits_flow.cpp',
      'integration/test_send_to_device_servers_flow.cpp',
      'integration/test_homeserver_vertical_slice_flow.cpp',
      'integration/test_retention_sweep_flow.cpp',
      'integration/test_commit_grouping_flow.cpp',
      'integration/test_postgresql_retention_flow.cpp',
      'integration/test_http_server_listener_flow.cpp',
      'integration/test_http_worker_fairness_flow.cpp',
      'integration/test_parked_long_poll_flow.cpp',
      'integration/test_unread_response_flow.cpp',
      'integration/test_join_room_flow.cpp',
      'integration/test_room_target_encoding_flow.cpp',
      'integration/test_third_party_invite_flow.cpp',
      'integration/test_gate_l_auth_flow.cpp',
      'integration/test_send_join_local_member_claims_flow.cpp',
      'integration/test_restricted_join_fallback_flow.cpp',
      'integration/test_invite_federation_flow.cpp',
      'integration/test_identity_service_flow.cpp',
      'integration/test_membership_template_flow.cpp',
      'integration/test_media_repository_security.cpp',
      'integration/test_media_on_demand_flow.cpp',
      'integration/test_media_streaming_flow.cpp',
      'integration/test_remote_media_cache_flow.cpp',
      'integration/test_remote_media_moderation_flow.cpp',
      'integration/test_public_room_summaries_flow.cpp',
      'integration/test_media_upload_flow.cpp',
      'integration/test_media_clamd_flow.cpp',
      'integration/test_url_preview_flow.cpp',
      'integration/test_remote_media_fetch_pool_flow.cpp',
      'integration/test_media_thumbnail_flow.cpp',
      'integration/test_media_thumbnail_revalidation_flow.cpp',
      'integration/test_security_audit_remote_media.cpp',
      'integration/test_oauth_account_creation_flow.cpp',
      'integration/test_oauth_authorization_flow.cpp',
      'integration/test_oauth_client_registration_flow.cpp',
      'integration/test_oauth_device_grant_flow.cpp',
      'integration/test_oauth_log_query_flow.cpp',
      'integration/test_oauth_metadata_flow.cpp',
      'integration/test_oauth_password_login_flow.cpp',
      'integration/test_oauth_token_flow.cpp',
      'integration/test_oauth_account_pages_flow.cpp',
      'integration/test_oauth_legacy_api_flow.cpp',
      'integration/test_oauth_login_hand_off_flow.cpp',
      'integration/test_observability_flow.cpp',
      'integration/test_admin_second_factor_flow.cpp',
      'integration/test_operator_admin_flow.cpp',
      'integration/test_registration_token_flow.cpp',
      'integration/test_admin_masquerade_refusal_flow.cpp',
      'integration/test_forged_member_join_flow.cpp',
      'integration/test_current_state_retraction_flow.cpp',
      'integration/test_pdu_ingestion_backfill_flow.cpp',
      'integration/test_peer_asserted_state_flow.cpp',
      'integration/PduRecoveryLedgerReset.cpp',
      'integration/test_pdu_recovery_limits_flow.cpp',
      'integration/test_persistent_homeserver_flow.cpp',
      'integration/test_device_lifecycle_flow.cpp',
      'integration/test_database_upgrade_flow.cpp',
      'integration/test_receipt_persistence_flow.cpp',
      'integration/test_database_nul_http_flow.cpp',
      'integration/test_database_nul_remaining_query_flow.cpp',
      'integration/test_database_nul_transport_flow.cpp',
      'integration/test_bounded_connect_flow.cpp',
      'integration/test_security_audit_directory_flow.cpp',
      'integration/test_security_audit_presence_flow.cpp',
      'integration/test_presence_flow.cpp',
      'integration/test_password_change_flow.cpp',
      'integration/test_security_audit_to_device_flow.cpp',
      'integration/test_security_audit_run2_to_device_flow.cpp',
      'integration/test_security_audit_login_snapshot_flow.cpp',
      'integration/test_security_audit_auth_4_admission_flow.cpp',
      'integration/test_security_audit_media_write_failures_flow.cpp',
      'integration/test_security_audit_membership_atomicity_flow.cpp',
      'integration/test_security_audit_write_pool_flow.cpp',
      'integration/test_security_audit_federated_to_device_flow.cpp',
      'integration/test_security_audit_worker_snapshot_flow.cpp',
      'integration/test_postgresql_persistence_flow.cpp',
      'integration/test_postgresql_store_behaviour_flow.cpp',
      'integration/test_postgresql_stored_rows_flow.cpp',
      'integration/test_postgresql_diagnostic_flow.cpp',
      'integration/test_security_audit_postgresql_reload_flow.cpp',
      'integration/test_security_audit_postgresql_media_flow.cpp',
      'integration/test_push_delivery_flow.cpp',
      'integration/test_push_user_isolation_flow.cpp',
      'integration/test_request_lock_contention_flow.cpp',
      'integration/test_request_exception_flow.cpp',
      'integration/test_create_room_state_reads_flow.cpp',
      'integration/test_runtime_hardening_flow.cpp',
      'integration/test_seccomp_sqlite_flow.cpp',
      'integration/test_secret_file_validation_flow.cpp',
      'integration/test_server_startup_hardening_flow.cpp',
      'integration/test_worker_relay_signature_flow.cpp',
      'integration/test_worker_snapshot_service_flow.cpp',
      'integration/test_worker_policy_authority_flow.cpp',
      'integration/test_policy_server_hook_flow.cpp',
      'integration/test_state_groups_flow.cpp',
      'integration/test_lazy_load_left_room_flow.cpp',
      'integration/test_sliding_sync_flow.cpp',
      'integration/test_sliding_sync_connection_size_flow.cpp',
      'integration/test_sliding_sync_connection_limits_flow.cpp',
      'integration/test_sliding_sync_hidden_rows_flow.cpp',
      'integration/test_sliding_sync_invites_flow.cpp',
      'integration/test_sliding_sync_list_filters_flow.cpp',
      'integration/test_sync_complement_fixture.cpp',
      'integration/test_sync_restore_flow.cpp',
      'integration/test_sync_stream_ceiling_flow.cpp',
      'integration/test_trust_safety_policy_flow.cpp',
      'integration/test_account_data_cap_flow.cpp',
      'integration/test_audit_flood_flow.cpp',
      'integration/test_client_server_endpoints_flow.cpp',
      'integration/test_client_server_input_validation_flow.cpp',
      'integration/test_create_room_encryption_policy_flow.cpp',
      'integration/test_create_room_entry_caps_flow.cpp',
      'integration/test_create_room_invite_3pid_flow.cpp',
      'integration/test_create_room_power_level_override_flow.cpp',
      'integration/test_device_caps_flow.cpp',
      'integration/test_delete_devices_cost_flow.cpp',
      'integration/test_client_key_claim_cap_flow.cpp',
      'integration/test_client_key_query_cost_flow.cpp',
      'integration/test_device_list_fanout_batch_flow.cpp',
      'integration/test_fallback_key_cap_flow.cpp',
      'integration/test_federation_edu_sink_cost_flow.cpp',
      'integration/test_key_backup_quota_flow.cpp',
      'integration/test_stored_user_data_bytes_flow.cpp',
      'integration/test_room_state_bytes_flow.cpp',
      'integration/test_filter_cap_flow.cpp',
      'integration/test_homeserver_cross_signing_upload_flow.cpp',
      'integration/test_homeserver_password_policy_flow.cpp',
      'integration/test_identity_bind_domains_flow.cpp',
      'integration/test_invite_permission_flow.cpp',
      'integration/test_key_signature_cap_flow.cpp',
      'integration/test_key_signature_cost_flow.cpp',
      'integration/test_key_backup_etag_flow.cpp',
      'integration/test_login_throttle_http_flow.cpp',
      'integration/test_login_token_flow.cpp',
      'integration/test_password_reset_address_throttle_flow.cpp',
      'integration/test_safety_report_cost_flow.cpp',
      'integration/test_uia_session_pool_flow.cpp',
      'integration/test_validation_session_cap_flow.cpp',
      'integration/test_media_reservation_sweep_flow.cpp',
      'integration/test_otk_cap_flow.cpp',
      'integration/test_otk_signature_validation_flow.cpp',
      'integration/test_outbound_dispatch_flow.cpp',
      'integration/test_push_fanout_cost_flow.cpp',
      'integration/test_relations_recursion_flow.cpp',
      'integration/test_review_regressions_flow.cpp',
      'integration/test_room_alias_caps_flow.cpp',
      'integration/test_room_event_storage_flow.cpp',
      'integration/test_room_upgrade_predecessor_flow.cpp',
      'integration/test_security_audit_auth_4_admission_http_flow.cpp',
      'integration/test_security_audit_http_3_flow.cpp',
      'integration/test_security_audit_m03_state_authz_flow.cpp',
      'integration/test_security_audit_run2_key_claim_upload_flow.cpp',
      'integration/test_security_audit_run2_room_tags_flow.cpp',
      'integration/test_security_audit_run2_to_device_send_flow.cpp',
      'integration/test_sync_bounded_reads_flow.cpp',
      'integration/test_receipt_thread_admission_flow.cpp',
      'integration/test_receipt_edu_commit_flow.cpp',
      'integration/test_presence_commit_flow.cpp',
      'integration/test_to_device_delivery_cost_flow.cpp',
      'integration/test_outbound_edu_cost_flow.cpp',
      'integration/test_sync_per_room_reads_flow.cpp',
      'integration/test_filter_list_cap_flow.cpp',
      'integration/test_room_scan_byte_budget_flow.cpp',
      'integration/test_room_read_examination_budget_flow.cpp',
      'integration/test_stored_invite_caps_flow.cpp',
      'integration/test_repeated_invite_flow.cpp',
      'integration/test_remote_invite_shares_flow.cpp',
      'integration/test_delayed_events_flow.cpp',
      'integration/test_sticky_events_sync_flow.cpp',
      'integration/test_delayed_events_routes_flow.cpp',
      'integration/test_sticky_events_send_flow.cpp',
      'integration/test_sticky_events_federation_flow.cpp',
      'integration/test_livekit_token_flow.cpp',
      'integration/test_livekit_delegation_flow.cpp',
      'integration/test_security_issues_460_463_flow.cpp',
      'integration/test_server_signing_key_lifecycle_flow.cpp',
      'integration/test_sync_dag_gap_flow.cpp',
      'integration/test_sync_handler_flow.cpp',
      'integration/test_sync_state_after_flow.cpp',
      'integration/test_sync_stream_position_flow.cpp',
      'integration/test_turn_shared_secret_flow.cpp',
      'integration/test_voip_discovery_flow.cpp',
    ),
    include_directories: inc,
    link_args: password_hash_cost_link_args,
    dependencies: [catch2_dep, thread_dep, libsodium_dep, openssl_dep, libpq_dep, sqlite_dep, libcurl_dep, resolv_dep],
    link_with: [appservice_lib, auth_lib, canonicaljson_lib, core_lib, config_lib, crypto_lib, database_lib, email_lib, events_lib, federation_lib, federation_worker_lib, homeserver_lib, http_lib, identity_lib, ipc_lib, media_lib, net_lib, oauth_lib, observability_lib, platform_lib, push_lib, rooms_lib, sync_lib, trust_safety_lib],
    cpp_args: [thumbnail_test_args, thumbnail_gate_test_args, federation_worker_test_args, server_test_args,
               '-DMEROVINGIAN_TEST_SOURCE_ROOT="' + meson.project_source_root() + '"'],
  )

# Integration tests spawn real dependencies (PostgreSQL, SQLite, thumbnail
# worker) and can be slow under sanitizers and on emulated BSD runners.
# The limit is 30 minutes on every platform (ADR-0509). scripts/build-bsd.sh
# doubles every limit by default, so the BSDs set half of it here. Every
# integration Meson test below keeps that limit: it is a hang detector, and no
# shard may take longer than the whole binary did.
  integration_tests_timeout = host_machine.system() in ['freebsd', 'netbsd', 'openbsd'] ? 900 : 1800

# The binary is split into Catch2 shards that run as parallel Meson tests, one
# per vCPU of a 4-vCPU CI runner, so the suite's wall time is a quarter of the
# binary's instead of all of it. Catch2 runs scenarios in random order by
# default with a seed chosen per process, and a shard takes a contiguous slice
# of that order: every shard must therefore get the same --order and numeric
# --rng-seed, or shards overlap and leave scenarios out. The fixed seed also
# interleaves the heavy files across shards. Two groups stay out of the shards:
#   [postgresql]  the scenarios sharing one MEROVINGIAN_TEST_POSTGRESQL_URI
#                 database run in a single process, never in two at once;
#   [serial]      a scenario that probes a free port and then lets a spawned
#                 server bind it, which another process's sockets can take, so
#                 it runs with no other test running (is_parallel: false).
# scripts/check-integration-shards.sh proves the union is the whole binary.
  integration_shard_count = 4
  integration_shard_seed = '271828'
  integration_shard_filter = '~[postgresql]~[serial]'
  integration_shard_order_args = ['--order', 'rand', '--rng-seed', integration_shard_seed]

  foreach shard_index : range(integration_shard_count)
    test(
      'integration-tests-shard-@0@-of-@1@'.format(shard_index + 1, integration_shard_count),
      integration_tests,
      args: [integration_shard_filter] + integration_shard_order_args + [
        '--shard-count', integration_shard_count.to_string(),
        '--shard-index', shard_index.to_string(),
      ],
      timeout: integration_tests_timeout,
      depends: thumbnail_test_depends,
      priority: 100,
    )
  endforeach

  # Without MEROVINGIAN_TEST_POSTGRESQL_URI every scenario here that needs the database skips, and Catch2 exits 4 when
  # every test it selects skips. --allow-running-no-tests keeps that from failing the suite, as for the serial test
  # below; the skips still reach the skip gate's report, which fails a job that has a database (ADR-0995).
  test(
    'integration-tests-postgresql',
    integration_tests,
    args: ['[postgresql]', '--allow-running-no-tests'],
    timeout: integration_tests_timeout,
    depends: thumbnail_test_depends,
    priority: 100,
  )

  # Its one scenario skips wherever the server cannot start under full hardening (root, a debug or sanitizer build,
  # no CAP_SETPCAP), and Catch2 exits 4 when every test it selects skips. --allow-running-no-tests keeps that from
  # failing the suite; the skip still reaches the skip gate's report (ADR-0546), and integration-shard-coverage
  # still fails a [serial] or [postgresql] filter that selects nothing (ADR-0951).
  test(
    'integration-tests-serial',
    integration_tests,
    args: ['[serial]', '--allow-running-no-tests'],
    timeout: integration_tests_timeout,
    depends: thumbnail_test_depends,
    is_parallel: false,
  )

  test(
    'integration-shard-coverage',
    shell,
    args: [
      meson.project_source_root() / 'scripts' / 'check-integration-shards.sh',
      integration_tests.full_path(),
      integration_shard_count.to_string(),
      integration_shard_seed,
      integration_shard_filter,
      '[postgresql]',
      '[serial]',
    ],
    depends: integration_tests,
    timeout: 300,
  )

  if get_option('build_live_tests')
    live_integration_tests = executable(
      'merovingian-live-integration-tests',
      sources: files(
        'integration/test_main.cpp',
        'support/UnhardenedTestProcess.cpp',
        'integration/test_live_synapse_federation.cpp',
      ),
      include_directories: inc,
      dependencies: [catch2_dep, thread_dep, libsodium_dep, openssl_dep, libpq_dep, sqlite_dep, libcurl_dep, resolv_dep],
      link_with: [appservice_lib, auth_lib, canonicaljson_lib, core_lib, config_lib, crypto_lib, database_lib, email_lib, events_lib, federation_lib, homeserver_lib, http_lib, identity_lib, ipc_lib, media_lib, net_lib, oauth_lib, observability_lib, platform_lib, push_lib, rooms_lib, sync_lib, trust_safety_lib],
    )

    test('live-integration-tests', live_integration_tests)
  endif

  if get_option('build_load_tests')
    load_tests = executable(
      'merovingian-load-tests',
      sources: files(
        'integration/test_main.cpp',
        'support/UnhardenedTestProcess.cpp',
        'integration/test_runtime_lock_soak_flow.cpp',
      ),
      include_directories: inc,
      dependencies: [catch2_dep, thread_dep, libsodium_dep, openssl_dep, libpq_dep, sqlite_dep, libcurl_dep, resolv_dep],
      link_with: [auth_lib, canonicaljson_lib, core_lib, config_lib, crypto_lib, database_lib, email_lib, events_lib, federation_lib, federation_worker_lib, homeserver_lib, http_lib, identity_lib, ipc_lib, media_lib, net_lib, oauth_lib, observability_lib, platform_lib, push_lib, rooms_lib, sync_lib, trust_safety_lib],
    )

#The harness's own default duration is short (2 s, MEROVINGIAN_LOCK_SOAK_SECONDS
#unset) so it is safe as a CI correctness gate; the meson timeout is generous
#so an operator-invoked long soak run(MEROVINGIAN_LOCK_SOAK_SECONDS=300, say)
#is not killed by the test runner itself.
    test('load-tests', load_tests, timeout: 900)
  endif

  subdir('smoke')
endif

if get_option('build_fuzz')
  subdir('fuzz')
endif
