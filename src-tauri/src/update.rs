//! Aviso de versão nova: pergunta ao Byte Code Hub só o número da versão mais
//! recente. Não envia nada do cofre, da conta nem a versão instalada. Quem
//! baixa e instala é a pessoa, pelo site.

use std::time::Duration;

const LATEST_URL: &str = "https://byte-code-hub.bytecodegroup.com.br/api/v1/latest/byte-vault";
const DOWNLOAD_URL: &str = "https://byte-code-hub.bytecodegroup.com.br/produtos/byte-vault";

#[derive(serde::Deserialize)]
struct Latest {
    version: Option<String>,
}

/// "1.10.2" -> [1, 10, 2]; qualquer outra coisa é recusada, porque vai para a tela.
fn parse(v: &str) -> Option<Vec<u32>> {
    v.split('.').map(|p| p.parse().ok()).collect()
}

fn newer(remote: &str, local: &str) -> bool {
    matches!((parse(remote), parse(local)), (Some(r), Some(l)) if r > l)
}

fn fetch() -> Option<String> {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(10)))
        .https_only(true)
        .user_agent("byte-vault")
        .build()
        .into();
    let latest: Latest = agent
        .get(LATEST_URL)
        .call()
        .ok()?
        .body_mut()
        .read_json()
        .ok()?;
    latest
        .version
        .filter(|v| newer(v, env!("CARGO_PKG_VERSION")))
}

/// Versão nova, se houver. Sem internet ou com erro no site: nada a avisar.
#[tauri::command]
pub async fn check_update() -> Option<String> {
    tauri::async_runtime::spawn_blocking(fetch)
        .await
        .ok()
        .flatten()
}

/// Abre a página de download no navegador (endereço fixo).
#[tauri::command]
pub fn open_download_page() -> Result<(), String> {
    open::that_detached(DOWNLOAD_URL)
        .map_err(|_| format!("Não foi possível abrir o navegador. Acesse {DOWNLOAD_URL}"))
}

#[cfg(test)]
mod tests {
    use super::newer;

    #[test]
    fn compara_versoes() {
        assert!(newer("0.10.0", "0.9.9"));
        assert!(!newer("0.1.0", "0.1.0"));
        assert!(!newer("0.1.0", "0.2.0"));
        assert!(!newer("9.9.<b>", "0.1.0"));
        assert!(!newer("", "0.1.0"));
    }
}
