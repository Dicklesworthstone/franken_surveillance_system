#![forbid(unsafe_code)]
//! Explicit local-live notification review and stopped-daemon custody inspection.

mod args;

use std::process::ExitCode;
use std::sync::Arc;

use fss_core::PrincipalId;
use fss_daemon::notification_outbox::{
    NotificationHistoryError, inspect_notification_history, inspect_notification_outbox,
    inspect_notification_site_history, query_filtered_admissions,
    render_notification_admission_page, render_notification_outbox_page_json,
    render_notification_outbox_page_text,
};
use fss_daemon::{DaemonError, query_live_notification_admissions, query_live_notification_outbox};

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
    if let Some(filter) = options.filter {
        return match query_filtered_admissions(
            &options.root,
            options.site_id.as_deref(),
            principal,
            filter,
            options.max_entries,
            options.after_event_id.as_ref(),
            options.expected_head,
        ) {
            Ok(Some(page)) => {
                println!("{}", page.render(options.json).trim_end());
                ExitCode::SUCCESS
            }
            Ok(None) => crate::fail_json(
                options.json,
                "ERR-PRECONDITION-STALE-001",
                "The cursor does not match this filter or recovery changed. Restart without the cursor or head pins",
            ),
            Err(error) => crate::fail_daemon(
                options.json,
                &error,
                "Cannot confirm admissions. Check the selected site and local daemon.",
            ),
        };
    }
    if options.admissions {
        let (_, page) = match query_live_notification_admissions(
            &options.root,
            options.site_id.as_deref(),
            principal,
            options.max_entries,
            options.after_event_id.as_ref(),
            options.expected_head,
        ) {
            Ok(result) => result,
            Err(error) => {
                return crate::fail_daemon(
                    options.json,
                    &error,
                    "Cannot confirm admissions. Check the selected site and local daemon.",
                );
            }
        };
        return match render_notification_admission_page(&page, options.json) {
            Ok(output) => {
                println!("{}", output.trim_end());
                ExitCode::SUCCESS
            }
            Err(error) => {
                let error = fss_daemon::DaemonError::from(error);
                crate::fail_daemon(
                    options.json,
                    &error,
                    "Cannot verify the admissions page. Check its head and recovery state.",
                )
            }
        };
    }
    let (_, page) = match query_live_notification_outbox(
        &options.root,
        options.site_id.as_deref(),
        principal,
        options.max_entries,
        options.after_event_id.as_ref(),
        options.expected_head,
    ) {
        Ok(result) => result,
        Err(error) => {
            return crate::fail_daemon(
                options.json,
                &error,
                "Cannot confirm the outbox. Check the selected site and local daemon.",
            );
        }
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
    let history = if let Some(mode) = options.history {
        Some(
            inspect_notification_site_history(
                &options.root,
                site_id,
                Arc::new(fss_object::HostSpoolIo),
                mode,
                options.max_entries as usize,
                options.after_record,
                options.expected_head,
            )
            .map(|page| {
                if options.json {
                    page.to_json()
                } else {
                    page.to_text()
                }
            }),
        )
    } else {
        options.history_event_id.as_ref().map(|event_id| {
            inspect_notification_history(
                &options.root,
                site_id,
                Arc::new(fss_object::HostSpoolIo),
                event_id,
                options.max_entries as usize,
                options.after_record,
                options.expected_head,
            )
            .map(|page| {
                if options.json {
                    page.to_json()
                } else {
                    page.to_text()
                }
            })
        })
    };
    if let Some(result) = history {
        return match result {
            Ok(rendered) => {
                println!("{}", rendered.trim_end());
                ExitCode::SUCCESS
            }
            Err(NotificationHistoryError::Stale) => crate::fail_json(
                options.json,
                "ERR-PRECONDITION-STALE-001",
                "Notification history head or cursor changed. Restart this query without a cursor or head pin.",
            ),
            Err(NotificationHistoryError::Persistence(error)) => {
                let error = DaemonError::NotificationHistory(error);
                crate::fail_daemon(
                    options.json,
                    &error,
                    "Cannot confirm notification history. Inspect the stopped site and reconcile the outbox.",
                )
            }
        };
    }
    let report = match inspect_notification_outbox(
        &options.root,
        site_id,
        Arc::new(fss_object::HostSpoolIo),
        options.max_entries as usize,
    ) {
        Ok(report) => report,
        Err(error) => {
            let error = DaemonError::NotificationHistory(error);
            return crate::fail_daemon(
                options.json,
                &error,
                "Cannot confirm the outbox. Inspect the stopped site before retrying any notification.",
            );
        }
    };
    if options.json {
        println!("{}", report.to_json());
    } else {
        println!(
            "fss-daemon notification outbox site={} head={} head_root={} entries={} review_required={} omitted={}",
            report.deployment_id,
            report.head.sequence,
            report.head.root.to_text(),
            report.total_entries,
            report.review_required_entries,
            report.omitted_entries,
        );
        for entry in &report.entries {
            println!(
                "candidate={} event={} revision={} first_revision={} observed_revisions={} unobserved_revisions={} review_status={} event_digest={} standing_admission={} delivery=unknown",
                entry.candidate_id.to_text(),
                entry.latest.event_id,
                entry.latest.event_revision,
                entry.first.event_revision,
                entry.observed_revisions,
                entry
                    .latest
                    .event_revision
                    .saturating_sub(entry.observed_revisions as u64),
                entry.latest.review_status(),
                entry.latest.event_digest.to_text(),
                entry.standing_status(),
            );
        }
        if report.omitted_entries > 0 {
            println!("Use --history all to page through retained observations for every incident.");
        }
        println!(
            "Review references only. Revalidate the current event and explicitly approve an exact notification route before delivery."
        );
    }
    ExitCode::SUCCESS
}
