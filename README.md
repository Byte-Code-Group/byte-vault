<div align="center">

<img src="ui/img/logo.png" alt="Byte Vault" width="96" />

# Byte Vault

**Gerenciador de senhas 100% offline e autenticador 2FA, escrito em Rust.**

App desktop nativo (Tauri v2) · Interface de terminal (TUI) · CLI scriptável

[![Release](https://img.shields.io/github/v/release/Byte-Code-Group/byte-vault?color=8b5cf6)](https://github.com/Byte-Code-Group/byte-vault/releases/latest)
[![CI](https://github.com/Byte-Code-Group/byte-vault/actions/workflows/ci.yml/badge.svg)](https://github.com/Byte-Code-Group/byte-vault/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-4f46e5)](LICENSE)

[**Baixar**](https://github.com/Byte-Code-Group/byte-vault/releases/latest) · [Segurança](SECURITY.md)

</div>

---

## Por que o Byte Vault

- **Sem nuvem, sem telemetria.** Seu cofre é um único arquivo `.bvlt` criptografado na sua máquina.
- **Criptografia moderna.** Argon2id para a senha mestra, XChaCha20-Poly1305 para os dados e limpeza de memória (`zeroize`) para chaves e senhas.
- **2FA em duas camadas.** Proteja o *cofre* com Keyfile e/ou TOTP (com códigos de recuperação), e use o próprio app como *autenticador* das suas contas.
- **Pronto para o dia a dia.** Gerador de senhas, área de transferência que se limpa sozinha e bloqueio automático por inatividade.

## Download

Baixe o instalador da [última versão](https://github.com/Byte-Code-Group/byte-vault/releases/latest):

| Sistema | Arquivo | Como instalar |
| --- | --- | --- |
| **Windows 10/11** | `Byte.Vault_x.y.z_x64-setup.exe` | Execute o instalador. Também há `.msi`. |
| **Ubuntu / Debian** | `byte-vault_x.y.z_amd64.deb` | `sudo apt install ./byte-vault_*.deb` |
| **Fedora / RHEL** | `byte-vault-x.y.z-1.x86_64.rpm` | `sudo dnf install ./byte-vault-*.rpm` |
| **Qualquer Linux** | `byte-vault_x.y.z_amd64.AppImage` | `chmod +x byte-vault_*.AppImage && ./byte-vault_*.AppImage` |

> **Windows:** os instaladores ainda não são assinados digitalmente, então o SmartScreen pode exibir um aviso. Clique em **Mais informações → Executar assim mesmo**.

## Recursos

### Cofre
- Credenciais com título, categoria (Login, E-mail, Cartão, Chave API, Nota, Outro), e-mail, usuário, senha, URL, tags, notas e favoritos.
- Histórico automático das últimas 10 senhas de cada credencial.
- Busca instantânea e filtros por categoria.

### Autenticação de dois fatores
- **Desbloqueio do cofre:** Keyfile criptográfico de 256 bits (misturado via BLAKE3 + HKDF-SHA256) e/ou TOTP com QR Code e códigos de recuperação de uso único.
- **Autenticador integrado:** salve segredos Base32 ou URIs `otpauth://` e veja os códigos de 6/8 dígitos ao vivo, com contagem regressiva.
- **Exportar para o celular:** gere o QR Code de qualquer credencial para escanear no Google Authenticator, Aegis, Ente Auth etc.

### Segurança operacional
- Senhas copiadas são apagadas da área de transferência depois de 20 segundos.
- Bloqueio automático após 5 minutos sem uso.
- Arquivos do cofre com permissão `0600` e gravação atômica (arquivo temporário + `fsync` + rename).

### Gerador de senhas
- Usa um gerador aleatório criptograficamente seguro (CSPRNG), com comprimento de 8 a 64 caracteres e escolha dos tipos de caractere.
- Opção para excluir caracteres ambíguos e estimativa de entropia.

## Onde fica o cofre

| Sistema | Caminho padrão |
| --- | --- |
| Linux | `~/.local/share/byte-vault/vault.bvlt` |
| Windows | `%LOCALAPPDATA%\byte-vault\vault.bvlt` |

Você pode abrir outro arquivo pelo botão **Trocar cofre** na tela inicial. **Faça backup do arquivo `.bvlt` (e do Keyfile, se usar).** Sem a senha mestra não existe forma de recuperar os dados.

## Terminal (TUI e CLI)

Para quem prefere o terminal, o mesmo cofre funciona via TUI e CLI:

```bash
cargo install --git https://github.com/Byte-Code-Group/byte-vault byte-vault
byte-vault tui
```

<details>
<summary><b>Atalhos da TUI</b></summary>

| Tecla | Ação |
| --- | --- |
| `a` | Nova credencial (`Ctrl+G` no formulário gera uma senha) |
| `e` | Editar credencial |
| `d` | Excluir credencial |
| `c` | Copiar senha (limpa em 20s) |
| `t` | Copiar código 2FA |
| `s` | Mostrar / ocultar senha |
| `f` | Favoritar |
| `g` | Gerador de senhas |
| `2` | 2FA do cofre |
| `/` | Buscar |
| `q` | Sair |

</details>

<details>
<summary><b>Comandos da CLI</b></summary>

```bash
# Criar cofre (opcionalmente com Keyfile e TOTP)
byte-vault init --with-keyfile ~/.local/share/byte-vault/vault.key --with-2fa

# Adicionar login com senha gerada
byte-vault add --title "GitHub" --email "dev@example.com" --username "myuser" --generate --url "https://github.com"

# Listar e buscar
byte-vault list --search github

# Copiar senha ou código 2FA
byte-vault get GitHub --copy
byte-vault totp GitHub --copy

# Gerar senha de 24 caracteres sem ambíguos
byte-vault gen --length 24 --exclude-ambiguous --copy

# 2FA do cofre
byte-vault 2fa status
byte-vault 2fa enable

# Trocar senha mestra
byte-vault passwd
```

</details>

## Compilar a partir do código

Requisitos: [Rust](https://rustup.rs) estável e [Tauri CLI v2](https://v2.tauri.app/start/prerequisites/) (no Linux também `webkit2gtk-4.1` e `gtk3`).

```bash
git clone https://github.com/Byte-Code-Group/byte-vault.git
cd byte-vault/src-tauri
cargo tauri build          # instaladores em src-tauri/target/release/bundle/
```

Testes do núcleo:

```bash
cargo test
```

### Publicar uma versão

1. Atualize `version` em `src-tauri/tauri.conf.json`, `src-tauri/Cargo.toml` e `Cargo.toml`.
2. Crie e envie a tag: `git tag v0.2.0 && git push origin v0.2.0`.
3. O workflow [Release](.github/workflows/release.yml) gera os instaladores de Linux e Windows e publica a release.

## Segurança

Veja [SECURITY.md](SECURITY.md) para o desenho criptográfico, o formato do arquivo e o modelo de ameaças.

## Licença

MIT © [Byte Code Group](https://github.com/Byte-Code-Group)
