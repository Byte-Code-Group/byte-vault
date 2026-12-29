use thiserror::Error;

/// Unified error type for Byte Vault operations.
#[derive(Debug, Error)]
pub enum VaultError {
    #[error("Erro de leitura ou gravação: {0}")]
    Io(#[from] std::io::Error),

    #[error("Dados do cofre em formato inválido: {0}")]
    Json(#[from] serde_json::Error),

    #[error("Erro de criptografia: {0}")]
    Crypto(String),

    #[error("Arquivo de cofre inválido: {0}")]
    InvalidHeader(String),

    #[error("Senha mestra incorreta.")]
    DecryptionFailed,

    #[error("Este cofre também pede o arquivo-chave.")]
    KeyfileRequired,

    #[error("Arquivo-chave inválido: {0}")]
    KeyfileInvalid(String),

    #[error("Este cofre pede um código 2FA.")]
    TotpRequired,

    #[error("Código 2FA incorreto.")]
    TotpInvalid,

    #[error("Segredo 2FA inválido: {0}")]
    InvalidTotpUri(String),

    #[error("Credencial não encontrada: {0}")]
    EntryNotFound(String),

    #[error("Já existe um arquivo em {0}")]
    VaultAlreadyExists(String),

    #[error("Nenhum cofre em {0}. Crie um com `byte-vault init`.")]
    VaultNotFound(String),

    #[error("Não foi possível copiar: {0}")]
    Clipboard(String),

    #[error("Operação cancelada.")]
    Cancelled,

    #[error("{0}")]
    InvalidInput(String),
}

impl VaultError {
    /// Message for a failed unlock. A wrong keyfile fails exactly like a wrong password,
    /// so vaults that use one must name both.
    pub fn unlock_message(&self, requires_keyfile: bool) -> String {
        match self {
            Self::DecryptionFailed if requires_keyfile => {
                "Senha mestra ou arquivo-chave incorreto.".into()
            }
            other => other.to_string(),
        }
    }
}
