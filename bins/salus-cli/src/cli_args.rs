use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::PathBuf;

use kernel_pqc::SUITE_SIG_RFC10073;
use zeroize::Zeroizing;

use crate::CliError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootstrapApplyOpts {
    pub url: String,
    pub setup_token: String,
    pub file: PathBuf,
    pub out_creds: Option<PathBuf>,
    pub ca_cert: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DpopProofOpts {
    pub method: String,
    pub url: String,
    pub seed_hex: Option<String>,
    pub access_token: Option<String>,
    pub alg: String,
    pub nonce: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenExchangeOpts {
    pub issuer: String,
    pub client_id: String,
    pub client_secret: String,
    pub audience: Option<String>,
    pub scope: Option<String>,
    pub subject_token: Option<String>,
    pub dpop: bool,
    pub dpop_alg: String,
    pub seed_hex: Option<String>,
    pub ca_cert: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HealthcheckOpts {
    pub worker: bool,
    pub url: Option<String>,
    pub ca_cert: Option<PathBuf>,
    pub sni: Option<String>,
    pub timeout_secs: u64,
}

#[derive(Clone, PartialEq, Eq)]
pub struct RewrapMasterOpts {
    pub old_seed_hex: Zeroizing<String>,
    pub new_seed_hex: Zeroizing<String>,
    pub local_vault_dir: Option<PathBuf>,
    pub database_url: Option<String>,
    pub dry_run: bool,
}

impl fmt::Debug for RewrapMasterOpts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RewrapMasterOpts")
            .field("old_seed_hex", &"[REDACTED]")
            .field("new_seed_hex", &"[REDACTED]")
            .field("local_vault_dir", &self.local_vault_dir)
            .field(
                "database_url",
                &self.database_url.as_ref().map(|_| "[CONFIGURED]"),
            )
            .field("dry_run", &self.dry_run)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SalusCommand {
    Help,
    Version,
    QuickstartInit {
        env_out: PathBuf,
        force: bool,
    },
    BootstrapApply(BootstrapApplyOpts),
    DpopProof(DpopProofOpts),
    TokenExchange(TokenExchangeOpts),
    VerifyToken {
        token: String,
        jwks_file: PathBuf,
        issuer: String,
        audience: String,
    },
    VerifyDpop {
        proof: String,
        method: String,
        url: String,
        access_token: Option<String>,
        jkt: Option<String>,
        max_skew_secs: i64,
    },
    KatBench {
        iterations: usize,
    },
    Healthcheck(HealthcheckOpts),
    KeysRewrapMaster(RewrapMasterOpts),
}

#[must_use]
pub const fn render_help_text() -> &'static str {
    "Salus IAM Auth CLI (Auth 2027 Post-Quantum Reference)\n\
Usage:\n  \
  salus quickstart init [--env-out .env] [--force]\n  \
  salus bootstrap apply --url <http://127.0.0.1:8460> --setup-token <tok> --file <manifest.json> [--out-creds <dir>]\n  \
  salus dpop proof --method <HTM> --url <HTU> [--seed-hex <64hex>] [--access-token <tok>] [--alg ML-DSA-65|Ed25519|MLDSA65-Ed25519-SHA512]\n  \
  salus token exchange --issuer <url/t/slug> --client-id <id> --client-secret <sec> [--audience <aud>] [--scope <s1>] [--dpop]\n  \
  salus verify token --token <jwt> --jwks-file <path> --issuer <iss> --audience <aud>\n  \
  salus verify dpop --proof <jws> --method <htm> --url <htu> [--access-token <tok>] [--jkt <jkt>]\n  \
  salus keys rewrap-master [--old-seed-hex <128hex>] [--new-seed-hex <128hex>] [--local-vault-dir <dir>] [--database-url <url>] [--dry-run]\n  \
  salus healthcheck [--worker] [--url <http://127.0.0.1:8460>] [--ca-cert <path>] [--sni <host>]\n  \
  salus kat-bench [--iterations 200]"
}

struct FlagMap {
    vals: BTreeMap<String, String>,
    switches: BTreeSet<String>,
}

impl FlagMap {
    fn parse(raw: &[String], bool_spec: &str, val_spec: &str) -> Result<Option<Self>, CliError> {
        let (mut vals, mut switches) = (BTreeMap::new(), BTreeSet::new());
        let mut it = raw.iter();
        while let Some(arg) = it.next() {
            if matches!(arg.as_str(), "-h" | "--help") {
                return Ok(None);
            }
            let (flag, inline) = match arg.split_once('=') {
                Some((k, v)) => (k, Some(v.to_owned())),
                None => (arg.as_str(), None),
            };
            if bool_spec.split_whitespace().any(|x| x == flag) {
                if inline.is_some() {
                    return Err(CliError::Usage(format!("flag '{flag}' takes no value")));
                }
                switches.insert(flag.to_owned());
            } else if val_spec.split_whitespace().any(|x| x == flag) {
                let v = match inline {
                    Some(v) if !v.is_empty() => v,
                    Some(_) => return Err(CliError::Usage(format!("empty value for '{flag}'"))),
                    None => it
                        .next()
                        .cloned()
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| CliError::Usage(format!("'{flag}' requires a value")))?,
                };
                vals.insert(flag.to_owned(), v);
            } else {
                return Err(CliError::Usage(format!("unknown flag '{flag}'")));
            }
        }
        Ok(Some(Self { vals, switches }))
    }

    fn opt(&self, k: &str) -> Option<String> {
        self.vals.get(k).cloned()
    }

    fn req(&self, k: &str) -> Result<String, CliError> {
        self.opt(k)
            .ok_or_else(|| CliError::Usage(format!("missing required option '{k}'")))
    }

    fn has(&self, k: &str) -> bool {
        self.switches.contains(k)
    }
}

pub fn parse_cli_args(args: &[String]) -> Result<SalusCommand, CliError> {
    let Some(first) = args.first().map(String::as_str) else {
        return Ok(SalusCommand::Help);
    };
    let sub = args.get(1).map(String::as_str);
    match (first, sub) {
        ("-h" | "--help" | "help", _) => Ok(SalusCommand::Help),
        ("-V" | "--version" | "version", _) => Ok(SalusCommand::Version),
        ("quickstart", Some("init")) => {
            let Some(f) = FlagMap::parse(&args[2..], "--force", "--env-out")? else {
                return Ok(SalusCommand::Help);
            };
            Ok(SalusCommand::QuickstartInit {
                env_out: PathBuf::from(f.opt("--env-out").unwrap_or_else(|| ".env".into())),
                force: f.has("--force"),
            })
        }
        ("bootstrap", Some("apply")) => {
            let spec = "--url --setup-token --file --out-creds --ca-cert";
            let Some(f) = FlagMap::parse(&args[2..], "", spec)? else {
                return Ok(SalusCommand::Help);
            };
            let setup_token = f
                .opt("--setup-token")
                .or_else(|| std::env::var("IAM_BOOTSTRAP_SETUP_TOKEN").ok())
                .filter(|t| !t.trim().is_empty())
                .ok_or_else(|| CliError::Usage("missing required '--setup-token'".into()))?;
            Ok(SalusCommand::BootstrapApply(BootstrapApplyOpts {
                url: f
                    .opt("--url")
                    .unwrap_or_else(|| "http://127.0.0.1:8460".into()),
                setup_token,
                file: PathBuf::from(f.req("--file")?),
                out_creds: f.opt("--out-creds").map(PathBuf::from),
                ca_cert: f.opt("--ca-cert").map(PathBuf::from),
            }))
        }
        ("dpop", Some("proof")) => {
            let spec = "--method --url --seed-hex --access-token --alg --nonce";
            let Some(f) = FlagMap::parse(&args[2..], "", spec)? else {
                return Ok(SalusCommand::Help);
            };
            Ok(SalusCommand::DpopProof(DpopProofOpts {
                method: f.req("--method")?.to_ascii_uppercase(),
                url: f.req("--url")?,
                seed_hex: f.opt("--seed-hex"),
                access_token: f.opt("--access-token"),
                alg: f.opt("--alg").unwrap_or_else(|| SUITE_SIG_RFC10073.into()),
                nonce: f.opt("--nonce"),
            }))
        }
        ("token", Some("exchange")) => {
            let spec = "--issuer --client-id --client-secret --audience --scope --subject-token --dpop-alg --seed-hex --ca-cert";
            let Some(f) = FlagMap::parse(&args[2..], "--dpop", spec)? else {
                return Ok(SalusCommand::Help);
            };
            Ok(SalusCommand::TokenExchange(TokenExchangeOpts {
                issuer: f.req("--issuer")?,
                client_id: f.req("--client-id")?,
                client_secret: f.req("--client-secret")?,
                audience: f.opt("--audience"),
                scope: f.opt("--scope"),
                subject_token: f.opt("--subject-token"),
                dpop: f.has("--dpop"),
                dpop_alg: f.opt("--dpop-alg").unwrap_or_else(|| "Ed25519".into()),
                seed_hex: f.opt("--seed-hex"),
                ca_cert: f.opt("--ca-cert").map(PathBuf::from),
            }))
        }
        ("verify", Some("token")) => {
            let Some(f) =
                FlagMap::parse(&args[2..], "", "--token --jwks-file --issuer --audience")?
            else {
                return Ok(SalusCommand::Help);
            };
            Ok(SalusCommand::VerifyToken {
                token: f.req("--token")?,
                jwks_file: PathBuf::from(f.req("--jwks-file")?),
                issuer: f.req("--issuer")?,
                audience: f.req("--audience")?,
            })
        }
        ("verify", Some("dpop")) => {
            let spec = "--proof --method --url --access-token --jkt --max-skew-secs";
            let Some(f) = FlagMap::parse(&args[2..], "", spec)? else {
                return Ok(SalusCommand::Help);
            };
            let max_skew_secs = match f.opt("--max-skew-secs") {
                Some(s) => s
                    .parse::<i64>()
                    .map_err(|_| CliError::Usage("invalid --max-skew-secs".into()))?,
                None => 60,
            };
            Ok(SalusCommand::VerifyDpop {
                proof: f.req("--proof")?,
                method: f.req("--method")?.to_ascii_uppercase(),
                url: f.req("--url")?,
                access_token: f.opt("--access-token"),
                jkt: f.opt("--jkt"),
                max_skew_secs,
            })
        }
        ("kat-bench", _) => {
            let Some(f) = FlagMap::parse(&args[1..], "", "--iterations")? else {
                return Ok(SalusCommand::Help);
            };
            let iterations = match f.opt("--iterations") {
                Some(s) => s
                    .parse::<usize>()
                    .map_err(|_| CliError::Usage("invalid --iterations".into()))?,
                None => 200,
            };
            Ok(SalusCommand::KatBench { iterations })
        }
        ("healthcheck" | "health", _) => {
            let spec = "--url --ca-cert --sni --timeout-secs";
            let Some(f) = FlagMap::parse(&args[1..], "--worker", spec)? else {
                return Ok(SalusCommand::Help);
            };
            let timeout_secs = match f.opt("--timeout-secs") {
                Some(s) => s
                    .parse::<u64>()
                    .map_err(|_| CliError::Usage("invalid --timeout-secs".into()))?,
                None => 3,
            };
            Ok(SalusCommand::Healthcheck(HealthcheckOpts {
                worker: f.has("--worker"),
                url: f.opt("--url"),
                ca_cert: f.opt("--ca-cert").map(PathBuf::from),
                sni: f.opt("--sni"),
                timeout_secs,
            }))
        }
        ("keys", Some("rewrap-master")) => {
            let spec = "--old-seed-hex --new-seed-hex --local-vault-dir --database-url";
            let Some(f) = FlagMap::parse(&args[2..], "--dry-run", spec)? else {
                return Ok(SalusCommand::Help);
            };
            let old_seed_hex = f
                .opt("--old-seed-hex")
                .or_else(|| std::env::var("IAM_PQC_MASTER_SEED_PREVIOUS_HEX").ok())
                .map(|s| Zeroizing::new(s.trim().to_owned()))
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    CliError::Usage(
                        "missing '--old-seed-hex' (or IAM_PQC_MASTER_SEED_PREVIOUS_HEX)".into(),
                    )
                })?;
            let new_seed_hex = f
                .opt("--new-seed-hex")
                .or_else(|| std::env::var("IAM_PQC_MASTER_SEED_HEX").ok())
                .map(|s| Zeroizing::new(s.trim().to_owned()))
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    CliError::Usage("missing '--new-seed-hex' (or IAM_PQC_MASTER_SEED_HEX)".into())
                })?;
            let local_vault_dir = f.opt("--local-vault-dir").map(PathBuf::from);
            let database_url = f
                .opt("--database-url")
                .or_else(|| {
                    if local_vault_dir.is_none() {
                        std::env::var("DATABASE_URL")
                            .ok()
                            .or_else(|| std::env::var("IAM_DATABASE_URL").ok())
                    } else {
                        None
                    }
                })
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty());
            if local_vault_dir.is_none() && database_url.is_none() {
                return Err(CliError::Usage(
                    "at least one target ('--local-vault-dir' or '--database-url' / DATABASE_URL) is required"
                        .into(),
                ));
            }
            Ok(SalusCommand::KeysRewrapMaster(RewrapMasterOpts {
                old_seed_hex,
                new_seed_hex,
                local_vault_dir,
                database_url,
                dry_run: f.has("--dry-run"),
            }))
        }
        _ => Err(CliError::Usage(format!(
            "unknown or incomplete command '{first}'"
        ))),
    }
}
