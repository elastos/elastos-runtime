use crate::install_transaction::InstallTransaction;

/// Explicit offline installer rescue may abort an unactivated
/// `Prepared`/`CandidatePending` transaction only while simultaneously holding
/// `.elastos.install.lock`, `controller.lock` (non-blocking exclusive lease),
/// and `host-process.lock`, after proving no live controller, Home host, or
/// managed runtime children remain.
pub(super) fn rescue_abandoned_pre_activation_restart(
    transaction: &InstallTransaction,
    source: &crate::sources::TrustedSource,
    request_id: &str,
    require_matching_publisher: bool,
) -> anyhow::Result<bool> {
    let data = transaction.data_dir();
    let Some(rescue_guard) =
        crate::update_controller::try_lock_abandoned_pre_activation_request(data, request_id)?
    else {
        return Ok(false);
    };
    if crate::host_lock::active_host_process(data)?.is_some() {
        return Ok(false);
    }
    super::runtime_location::verify_install_target(
        data,
        transaction.binary_path(),
        None,
        source,
        require_matching_publisher,
    )?;
    let _offline = crate::host_lock::acquire_host_process_lock(data, "update", "offline")?;
    crate::runtime_control::gateway_children::refuse_unreconciled_groups(data)?;
    transaction.abort_pre_activation_restart()?;
    rescue_guard.clear()?;
    Ok(true)
}
