#![forbid(unsafe_code)]
//! Explicit local-live notification review and stopped-daemon custody inspection.

mod args;

use std::process::ExitCode;
use std::sync::Arc;

use fss_core::PrincipalId;
use fss_daemon::notification_outbox::{
    inspect_notification_outbox, render_notification_outbox_page_json,
    render_notification_outbox_page_text,
};
use fss_daemon::{DaemonError, query_live_notification_outbox};

use args::NotificationOutboxArgs;

pub(crate) fn run(args: &[String]) -> ExitCode {
    let options = match NotificationOutboxArgs::parse(args) {
        Ok(options) => options,
        Err(reason) => {
            return crate::fail_json(
                args.iter().any(|arg| arg == "--json"),
                "ERR-DAEMON-MANIFEST-INVALID-001",
                reason,
            );
        }
    };
    if options.live {
        return live(&options);
    }
    offline(&options)
}

fn live(options: &NotificationOutboxArgs) -> ExitCode {
    let Ok(principal) = PrincipalId::parse("principal:local-operator") else {
        return crate::fail_json(
            options.json,
            "ERR-DAEMON-IPC-001",
            "invalid operator principal",
        );
    };
    let (_, page) = match query_live_notification_outbox(
        &options.root,
        options.site_id.as_deref(),
        principal,
        options.max_entries,
        options.after_event_id.as_ref(),
        options.expected_head,
    ) {
        Ok(result) => result,
        Err(error) => return crate::fail_json(options.json, error.error_id(), &error.to_string()),
    };
    if options.json {
        println!("{}", render_notification_outbox_page_json(&page));
    } else {
        print!("{}", render_notification_outbox_page_text(&page));
    }
    ExitCode::SUCCESS
}

fn offline(options: &NotificationOutboxArgs) -> ExitCode {
    let Some(site_id) = options.site_id.as_deref() else {
        return crate::fail_json(
            options.json,
            "ERR-DAEMON-MANIFEST-INVALID-001",
            "offline inspection requires --site-id to bind notification custody",
        );
    };
    let report = match inspect_notification_outbox(
        &options.root,
        site_id,
        Arc::new(fss_object::HostSpoolIo),
        options.max_entries as usize,
    ) {
        Ok(report) => report,
        Err(error) => {
            let error = DaemonError::NotificationHistory(error);
            return crate::fail_json(options.json, error.error_id(), &error.to_string());
        }
    };
    if options.json {
        println!("{}", report.to_json());
    } else {
        println!(
            "fss-daemon notification outbox site={} head={} entries={} review_required={} omitted={}",
            report.deployment_id,
            report.head.sequence,
            report.total_entries,
            report.review_required_entries,
            report.omitted_entries,
        );
        for entry in &report.entries {
            println!(
                "candidate={} event={} revision={} review_status={} event_digest={}",
                entry.candidate_id.to_text(),
                entry.latest.event_id,
                entry.latest.event_revision,
                entry.latest.review_status(),
                entry.latest.event_digest.to_text(),
            );
        }
        println!(
            "Review references only. Revalidate the current event and explicitly approve an exact notification route before delivery."
        );
    }
    ExitCode::SUCCESS
}
