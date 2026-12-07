![Laravel Rust CCPA Risk Assessments](banners/laravel-rust-ccpa-risk-assessments.png)

# Laravel Rust CCPA Risk Assessments

[![Release](https://img.shields.io/github/v/release/jeffersongoncalves/laravel-rust-ccpa-risk-assessments?style=flat-square)](https://github.com/jeffersongoncalves/laravel-rust-ccpa-risk-assessments/releases)
[![Tests](https://img.shields.io/github/actions/workflow/status/jeffersongoncalves/laravel-rust-ccpa-risk-assessments/tests.yml?branch=main&label=tests&style=flat-square)](https://github.com/jeffersongoncalves/laravel-rust-ccpa-risk-assessments/actions/workflows/tests.yml)
[![License](https://img.shields.io/github/license/jeffersongoncalves/laravel-rust-ccpa-risk-assessments?style=flat-square)](LICENSE.md)

CCPA/CPRA risk assessments (CCPA Regulations §§7150-7157) for [Laravel for Rust](https://laravel.com/rust): describe a processing activity's purpose and necessity, score its risks (likelihood x impact, 1 to 3, with LINDDUN threats) before and after the safeguards, record the reviewers' opinion (§7152), approve it, review it at least every three years (§7155) and record when it was submitted to the California Privacy Protection Agency (§7157). `candidates()` lists the processing activities of [laravel-rust-ccpa-notices](https://github.com/jeffersongoncalves/laravel-rust-ccpa-notices) that present a significant risk (§7150(b)): selling or sharing personal information, or processing sensitive personal information.

Rust port of [jeffersongoncalves/laravel-ccpa-risk-assessments](https://github.com/jeffersongoncalves/laravel-ccpa-risk-assessments).

> Laravel for Rust is in beta (0.x). This crate follows it and may break with it until 1.0.
>
> This crate gives you tooling. It does not make you compliant on its own. Automated decision-making for significant decisions, profiling of workers or students, and training such technology still need your judgment.

## Installation

```toml
[dependencies]
laravel-rust-ccpa = { git = "https://github.com/jeffersongoncalves/laravel-rust-ccpa" }
laravel-rust-ccpa-notices = { git = "https://github.com/jeffersongoncalves/laravel-rust-ccpa-notices" }
laravel-rust-ccpa-risk-assessments = { git = "https://github.com/jeffersongoncalves/laravel-rust-ccpa-risk-assessments" }
```

```rust
providers.add(CcpaNoticesServiceProvider);
providers.add(laravel_rust_ccpa_risk_assessments::CcpaRiskAssessmentsServiceProvider); // migration + ccpa:risk-assessments
```

| Env | Default | |
|---|---|---|
| `CCPA_RISK_ASSESSMENTS_REVIEW_EVERY` | `3 years` | Next review after approval (any span: `1 year`, `P3Y`). Also review within 45 days of a material change. |

## Usage

```rust
use laravel_rust_ccpa_risk_assessments::{self as assessments, Content, Risk, Threat};

let content = Content {
    title: "Precise location".into(),
    processing_activity_id: Some(delivery.id),
    necessity: Some("Needed to deliver orders".into()),
    risks: vec![
        Risk::new("Location leak", 2, 3)                          // high
            .threat(Threat::DataDisclosure)
            .mitigated("Coarse location after delivery", 1, 3),  // residual: medium
    ],
    reviewer_opinion: Some("Proceed".into()),
    ..Content::default()
};
let mut assessment = assessments::draft(content.clone()).await?;
assessments::approve(&mut assessment, "Privacy team").await?;    // next_review_at = now + review_every
assessments::mark_submitted(&mut assessment).await?;             // sent to the CPPA

assessment.highest_risk(true)?;                                  // Some(RiskLevel::Medium)
assessments::revise(&mut assessment, content).await?;            // any change sends it back to draft
assessments::due_for_review().await?;
assessments::candidates().await?;                                // activities that need one, with the reasons
assessments::export(&assessment).await?;                         // JSON, each risk with level and residual_level
```

Levels: likelihood x impact of 6 or more is high, 3 or more medium, else low. Candidate reasons: `selling_sharing`, `sensitive_pi`.

```bash
your-app ccpa:risk-assessments          # assessments, then the activities still missing one
your-app ccpa:risk-assessments --json
```

## Errors

Every function returns `laravel::Result`: a likelihood or impact outside 1..=3 and approving without any risk are errors. Differences from the PHP package: content changes go through `revise` (no model `updating` hook); it always resets the approval.

## Testing

```bash
cargo test
```

On Windows, run the database tests in Docker (`rust:1`); SQLite paths on `D:\` trip the test database.

## License

The MIT License (MIT). See [LICENSE](LICENSE.md).
