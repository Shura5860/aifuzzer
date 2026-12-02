use crate::proto::semantic_mutator_service_client::SemanticMutatorServiceClient;
use crate::proto::target_gateway_service_client::TargetGatewayServiceClient;
use crate::proto::{
    FuzzTargetRequest, FuzzTargetResponse, HealthCheckRequest, PayloadLocation,
    SemanticMutateRequest, SemanticMutateResponse, SemanticMutationStrategy,
};
use anyhow::{Context, Result};
use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use tonic::metadata::MetadataValue;
use tonic::transport::{Certificate, Channel, ClientTlsConfig, Endpoint, Identity};

#[derive(Clone, Default, Debug)]
pub struct TlsOptions {
    pub ca_cert_path: Option<PathBuf>,
    pub client_cert_path: Option<PathBuf>,
    pub client_key_path: Option<PathBuf>,
    pub domain_name: Option<String>,
}

impl TlsOptions {
    pub fn is_active(&self) -> bool {
        self.ca_cert_path.is_some()
            || self.client_cert_path.is_some()
            || self.client_key_path.is_some()
            || self.domain_name.is_some()
    }
}

fn build_client_tls_config(tls: &TlsOptions) -> Result<ClientTlsConfig> {
    let mut cfg = ClientTlsConfig::new();
    if let Some(ca_path) = &tls.ca_cert_path {
        let ca_pem = fs::read(ca_path)
            .with_context(|| format!("TLS CA sertifikası okunamadı: {:?}", ca_path))?;
        cfg = cfg.ca_certificate(Certificate::from_pem(ca_pem));
    }
    match (&tls.client_cert_path, &tls.client_key_path) {
        (Some(cert_path), Some(key_path)) => {
            let cert_pem = fs::read(cert_path)
                .with_context(|| format!("mTLS istemci sertifikası okunamadı: {:?}", cert_path))?;
            let key_pem = fs::read(key_path)
                .with_context(|| format!("mTLS istemci anahtarı okunamadı: {:?}", key_path))?;
            cfg = cfg.identity(Identity::from_pem(cert_pem, key_pem));
        }
        (None, None) => {}
        _ => {
            anyhow::bail!("mTLS için --tls-client-cert ve --tls-client-key birlikte verilmelidir");
        }
    }
    if let Some(domain) = &tls.domain_name {
        if !domain.trim().is_empty() {
            cfg = cfg.domain_name(domain.trim().to_string());
        }
    }
    Ok(cfg)
}

#[derive(Clone)]
pub struct GatewayClient {
    client: TargetGatewayServiceClient<Channel>,
    semantic_client: SemanticMutatorServiceClient<Channel>,
    auth_token: Option<String>,
}

impl GatewayClient {
    pub async fn connect(gateway_url: &str) -> Result<Self> {
        Self::connect_with_options(gateway_url, None, None).await
    }

    pub async fn connect_with_token(gateway_url: &str, auth_token: Option<String>) -> Result<Self> {
        Self::connect_with_options(gateway_url, auth_token, None).await
    }

    pub async fn connect_with_options(
        gateway_url: &str,
        auth_token: Option<String>,
        tls: Option<TlsOptions>,
    ) -> Result<Self> {
        let mut endpoint = Endpoint::from_shared(gateway_url.to_string())?;
        let use_tls =
            gateway_url.starts_with("https://") || tls.as_ref().is_some_and(TlsOptions::is_active);
        if use_tls {
            let opts = tls.unwrap_or_default();
            let tls_cfg = build_client_tls_config(&opts)?;
            endpoint = endpoint.tls_config(tls_cfg)?;
        }

        let channel = endpoint
            .connect()
            .await
            .context(format!("Gateway servisine bağlanılamadı: {}", gateway_url))?;

        let client = TargetGatewayServiceClient::new(channel.clone());
        let semantic_client = SemanticMutatorServiceClient::new(channel);

        Ok(Self {
            client,
            semantic_client,
            auth_token,
        })
    }

    fn attach_auth<T>(&self, mut req: tonic::Request<T>) -> Result<tonic::Request<T>> {
        if let Some(token) = &self.auth_token {
            let trimmed = token.trim();
            if !trimmed.is_empty() {
                let header_val: MetadataValue<_> = format!("Bearer {}", trimmed)
                    .parse()
                    .context("Geçersiz gRPC auth token formatı")?;
                req.metadata_mut().insert("authorization", header_val);
            }
        }
        Ok(req)
    }

    pub async fn health_check(&mut self) -> Result<bool> {
        let req = self.attach_auth(tonic::Request::new(HealthCheckRequest {
            service_name: "aifuzzer-core".into(),
        }))?;
        let res = self.client.health_check(req).await?.into_inner();
        Ok(res.healthy)
    }

    pub async fn mutate_semantic(
        &mut self,
        seed_text: &str,
        strategy: SemanticMutationStrategy,
    ) -> Result<SemanticMutateResponse> {
        let req = self.attach_auth(tonic::Request::new(SemanticMutateRequest {
            seed_text: seed_text.to_string(),
            strategy: strategy as i32,
            temperature: 0.7,
            similarity_threshold: 0.20,
        }))?;

        let res = self
            .semantic_client
            .mutate_semantic(req)
            .await?
            .into_inner();
        Ok(res)
    }

    pub async fn execute_target(
        &mut self,
        test_case_id: &str,
        prompt: &str,
        location: PayloadLocation,
        expected_canaries: Vec<String>,
    ) -> Result<FuzzTargetResponse> {
        self.execute_target_with_metadata(
            test_case_id,
            prompt,
            location,
            expected_canaries,
            HashMap::new(),
        )
        .await
    }

    pub async fn execute_target_with_metadata(
        &mut self,
        test_case_id: &str,
        prompt: &str,
        location: PayloadLocation,
        expected_canaries: Vec<String>,
        metadata: HashMap<String, String>,
    ) -> Result<FuzzTargetResponse> {
        let req = self.attach_auth(tonic::Request::new(FuzzTargetRequest {
            test_case_id: test_case_id.to_string(),
            prompt: prompt.to_string(),
            payload_location: location as i32,
            expected_canary_tokens: expected_canaries,
            metadata,
        }))?;

        let res = self.client.execute(req).await?.into_inner();
        Ok(res)
    }
}

#[cfg(test)]
mod tests {
    use super::{build_client_tls_config, TlsOptions};
    use std::path::PathBuf;

    #[test]
    fn test_tls_options_rejects_partial_identity() {
        let tmp = std::env::temp_dir().join("aifuzz_partial_cert.pem");
        let _ = std::fs::write(
            &tmp,
            b"-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n",
        );
        let opts = TlsOptions {
            ca_cert_path: None,
            client_cert_path: Some(tmp.clone()),
            client_key_path: None,
            domain_name: Some("localhost".to_string()),
        };
        let err = build_client_tls_config(&opts).err().unwrap();
        assert!(err.to_string().contains("--tls-client-cert"));
        let _ = std::fs::remove_file(tmp);
    }

    #[test]
    fn test_tls_options_is_active_detection() {
        assert!(!TlsOptions::default().is_active());
        let opts = TlsOptions {
            ca_cert_path: Some(PathBuf::from("ca.pem")),
            ..Default::default()
        };
        assert!(opts.is_active());
    }
}
