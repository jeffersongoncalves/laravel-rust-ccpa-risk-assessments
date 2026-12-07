use laravel::config::Env;
use laravel::testing::prelude::*;
use laravel_rust_ccpa::{CcpaField, CcpaServiceProvider, DataCategory, Field, ModelSpec};
use laravel_rust_ccpa_notices::{Activity, CcpaNoticesServiceProvider, register};
use laravel_rust_ccpa_risk_assessments::{
    CcpaRiskAssessmentsServiceProvider, Content, Risk, RiskLevel, Threat, approve, candidates,
    draft, due_for_review, export, mark_submitted, revise,
};

fn app() -> Application {
    Application::configure()
        .replace_env(Env::from_iter([
            ("APP_ENV", "testing"),
            (
                "APP_KEY",
                "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            ),
            ("DB_CONNECTION", "primary"),
            ("DATABASE_URL", "sqlite::memory:"),
            ("CCPA_RISK_ASSESSMENTS_REVIEW_EVERY", "-1 day"),
        ]))
        .with_providers(|providers| {
            providers.add(
                CcpaServiceProvider::new()
                    .model(
                        ModelSpec::new("Customer", "customers")
                            .field(Field::new("location").category(DataCategory::Sensitive)),
                    )
                    .model(
                        ModelSpec::new("Visitor", "visitors").field(Field::new("ad_id").shared()),
                    ),
            );
            providers.add(CcpaNoticesServiceProvider);
            providers.add(CcpaRiskAssessmentsServiceProvider);
        })
        .refresh_database()
        .create()
}

#[test]
fn scores_risks() {
    assert_eq!(RiskLevel::score(1, 2).unwrap(), RiskLevel::Low);
    assert_eq!(RiskLevel::score(3, 1).unwrap(), RiskLevel::Medium);
    assert_eq!(RiskLevel::score(2, 3).unwrap(), RiskLevel::High);
    assert!(RiskLevel::score(4, 1).is_err());
}

#[tokio::test]
async fn assessment_lifecycle_and_candidates() {
    app()
        .scope(async || {
            let delivery = register(Activity {
                name: "Delivery".into(),
                purpose: "Deliver orders".into(),
                models: vec!["Customer".into()],
                ..Activity::default()
            })
            .await?;
            register(Activity {
                name: "Ads".into(),
                purpose: "Cross-context behavioral advertising".into(),
                models: vec!["Visitor".into(), "Customer".into()],
                ..Activity::default()
            })
            .await?;
            register(Activity {
                name: "Billing".into(),
                purpose: "Invoices".into(),
                ..Activity::default()
            })
            .await?;

            let found = candidates().await?;
            let names: Vec<_> = found
                .iter()
                .map(|c| (c.activity.name.as_str(), c.reasons.clone()))
                .collect();
            assert_eq!(
                names,
                [
                    ("Ads", vec!["selling_sharing", "sensitive_pi"]),
                    ("Delivery", vec!["sensitive_pi"])
                ]
            );

            let content = Content {
                title: "Precise location".into(),
                processing_activity_id: Some(delivery.id),
                ..Content::default()
            };
            let mut assessment = draft(content.clone()).await?;
            assert!(
                approve(&mut assessment, "Privacy team").await.is_err(),
                "no risks yet"
            );

            let risks = vec![
                Risk::new("Location leak", 2, 3)
                    .threat(Threat::DataDisclosure)
                    .mitigated("Coarse location after delivery", 1, 3),
            ];
            revise(
                &mut assessment,
                Content {
                    risks: risks.clone(),
                    ..content.clone()
                },
            )
            .await?;
            assert_eq!(assessment.highest_risk(false)?, Some(RiskLevel::High));
            assert_eq!(assessment.highest_risk(true)?, Some(RiskLevel::Medium));

            approve(&mut assessment, "Privacy team").await?;
            assert!(assessment.is_approved());
            assert_eq!(due_for_review().await?.len(), 1, "interval of -1 day");
            assert_eq!(candidates().await?.len(), 1, "delivery is assessed now");

            mark_submitted(&mut assessment).await?;
            let json = export(&assessment).await?;
            assert_eq!(json["processing_activity"], "Delivery");
            assert_eq!(json["risks"][0]["level"], "high");
            assert_eq!(json["highest_residual_risk"], "medium");
            assert!(json["submitted_at"].is_string());

            revise(
                &mut assessment,
                Content {
                    risks,
                    reviewer_opinion: Some("Ok".into()),
                    ..content
                },
            )
            .await?;
            assert!(!assessment.is_approved(), "edits send it back to draft");
            Ok::<(), laravel::Error>(())
        })
        .await
        .unwrap();
}
