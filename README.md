<p align="center">
  <img src="https://capsule-render.vercel.app/api?type=waving&color=0:0f0b1e,50:5b30d9,100:8b5cf6&height=120&section=header" width="100%" alt="" />
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="ui/img/horizontal-fundo-escuro.svg" />
    <img src="ui/img/horizontal-fundo-claro.svg" alt="Byte Vault" width="360" />
  </picture>
</p>

<p align="center">Senhas e 2FA. Seu cofre nunca sai do computador.</p>

<p align="center">
  <img src="https://readme-typing-svg.demolab.com?font=JetBrains+Mono&weight=600&size=20&duration=2600&pause=900&color=8B5CF6&center=true&vCenter=true&width=620&lines=Argon2id+%2B+XChaCha20-Poly1305;Sem+nuvem.+Sem+telemetria.;App+desktop+%C2%B7+TUI+%C2%B7+CLI;Seu+cofre+%C3%A9+um+arquivo+.bvlt" alt="Argon2id + XChaCha20-Poly1305 · Sem nuvem · App desktop, TUI e CLI" />
</p>

<p align="center">
  <a href="https://github.com/Byte-Code-Group/byte-vault/releases/latest"><img src="https://img.shields.io/github/v/release/Byte-Code-Group/byte-vault?style=for-the-badge&color=8b5cf6&labelColor=0f0b1e&label=release" alt="Release" /></a>
  <a href="https://github.com/Byte-Code-Group/byte-vault/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/Byte-Code-Group/byte-vault/ci.yml?style=for-the-badge&labelColor=0f0b1e&label=CI" alt="CI" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/licen%C3%A7a-MIT-8b5cf6?style=for-the-badge&labelColor=0f0b1e" alt="Licença MIT" /></a>
  <img src="https://img.shields.io/badge/Rust-Tauri%20v2-8b5cf6?style=for-the-badge&logo=rust&logoColor=e7ecf6&labelColor=0f0b1e" alt="Rust + Tauri v2" />
</p>

<p align="center">
  <a href="https://byte-code-hub.bytecodegroup.com.br/produtos/byte-vault"><b>⬇️ Baixar</b></a> ·
  <a href="#-recursos">Recursos</a> ·
  <a href="#%EF%B8%8F-terminal-tui-e-cli">Terminal</a> ·
  <a href="#-compilar-a-partir-do-c%C3%B3digo">Compilar</a> ·
  <a href="SECURITY.md">Segurança</a>
</p>

---

## 💡 Por que o Byte Vault

<table>
  <tr>
    <td width="50%" valign="top">
      <h3>☁️ Sem nuvem, sem telemetria</h3>
      Seu cofre é um único arquivo <code>.bvlt</code> criptografado, guardado na sua máquina. A única conexão do app é o aviso de versão nova: ele consulta só o número da versão no Byte Code Hub e dá para desligar.
    </td>
    <td width="50%" valign="top">
      <h3>🔐 Criptografia moderna</h3>
      Argon2id para a senha mestra, XChaCha20-Poly1305 para os dados e <code>zeroize</code> para limpar chaves e senhas da memória.
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <h3>📲 2FA em duas camadas</h3>
      Proteja o <i>cofre</i> com Keyfile e/ou TOTP, com códigos de recuperação. E use o próprio app como <i>autenticador</i> das suas contas.
    </td>
    <td width="50%" valign="top">
      <h3>⚡ Pronto para o dia a dia</h3>
      Gerador de senhas, área de transferência que se limpa sozinha e bloqueio automático por inatividade.
    </td>
  </tr>
</table>

## 🧬 Como o cofre é protegido

```mermaid
flowchart LR
    S["Senha mestra"] --> A["Argon2id"]
    K["Keyfile 256 bits<br/>(opcional)"] --> B["BLAKE3 + HKDF-SHA256"]
    A --> B
    B --> C["Chave do cofre"]
    T["TOTP + códigos<br/>de recuperação<br/>(opcional)"] -. desbloqueio .-> C
    C --> X["XChaCha20-Poly1305"]
    X --> F[("vault.bvlt<br/>permissão 0600<br/>gravação atômica")]

    classDef no fill:#121927,stroke:#8b5cf6,stroke-width:2px,color:#e7ecf6;
    class S,A,K,B,C,T,X,F no;
```

> O desenho criptográfico completo, o formato do arquivo e o modelo de ameaças estão em [SECURITY.md](SECURITY.md).

## ⬇️ Download

Baixe o instalador grátis no [Byte Code Hub](https://byte-code-hub.bytecodegroup.com.br/produtos/byte-vault) (só precisa de uma conta):

| Sistema | Arquivo | Como instalar |
| --- | --- | --- |
| 🪟 **Windows 10/11** | `Byte.Vault_x.y.z_x64-setup.exe` | Execute o instalador. Também há `.msi`. |
| 🐧 **Ubuntu / Debian** | `byte-vault_x.y.z_amd64.deb` | `sudo apt install ./byte-vault_*.deb` |
| 🎩 **Fedora / RHEL** | `byte-vault-x.y.z-1.x86_64.rpm` | `sudo dnf install ./byte-vault-*.rpm` |
| 📦 **Qualquer Linux** | `byte-vault_x.y.z_amd64.AppImage` | `chmod +x byte-vault_*.AppImage && ./byte-vault_*.AppImage` |

> [!NOTE]
> **Windows:** os instaladores ainda não são assinados digitalmente, então o SmartScreen pode exibir um aviso. Clique em **Mais informações → Executar assim mesmo**.

## ✨ Recursos

<details open>
<summary><b>🗄️ Cofre</b></summary>

- Credenciais com título, categoria (Login, E-mail, Cartão, Chave API, Nota, Outro), e-mail, usuário, senha, URL, tags, notas e favoritos.
- Histórico automático das últimas 10 senhas de cada credencial.
- Busca instantânea e filtros por categoria.

</details>

<details open>
<summary><b>📲 Autenticação de dois fatores</b></summary>

- **Desbloqueio do cofre:** Keyfile criptográfico de 256 bits (misturado via BLAKE3 + HKDF-SHA256) e/ou TOTP com QR Code e códigos de recuperação de uso único.
- **Autenticador integrado:** salve segredos Base32 ou URIs `otpauth://` e veja os códigos de 6/8 dígitos ao vivo, com contagem regressiva.
- **Exportar para o celular:** gere o QR Code de qualquer credencial para escanear no Google Authenticator, Aegis, Ente Auth etc.

</details>

<details open>
<summary><b>🛡️ Segurança operacional</b></summary>

- Senhas copiadas são apagadas da área de transferência depois de 20 segundos.
- Bloqueio automático após 5 minutos sem uso.
- Arquivos do cofre com permissão `0600` e gravação atômica (arquivo temporário + `fsync` + rename).

</details>

<details open>
<summary><b>🎲 Gerador de senhas</b></summary>

- Usa um gerador aleatório criptograficamente seguro (CSPRNG), com comprimento de 8 a 64 caracteres e escolha dos tipos de caractere.
- Opção para excluir caracteres ambíguos e estimativa de entropia.

</details>

## 📁 Onde fica o cofre

| Sistema | Caminho padrão |
| --- | --- |
| Linux | `~/.local/share/byte-vault/vault.bvlt` |
| Windows | `%LOCALAPPDATA%\byte-vault\vault.bvlt` |

Você pode abrir outro arquivo pelo botão **Trocar cofre** na tela inicial.

> [!WARNING]
> **Faça backup do arquivo `.bvlt` (e do Keyfile, se usar).** Sem a senha mestra não existe forma de recuperar os dados.

## ⌨️ Terminal (TUI e CLI)

Para quem prefere o terminal, o mesmo cofre funciona via TUI e CLI:

```bash
cargo install --git https://github.com/Byte-Code-Group/byte-vault byte-vault
byte-vault tui
```

<details>
<summary><b>Atalhos da TUI</b></summary>

| Tecla | Ação |
| --- | --- |
| `a` | Nova credencial (no formulário, `Ctrl+G` gera uma senha e `Ctrl+P` mostra) |
| `e` | Editar credencial |
| `d` | Excluir credencial |
| `c` | Copiar senha (limpa em 20s) |
| `t` | Copiar código 2FA |
| `s` | Mostrar / ocultar senha |
| `f` | Favoritar |
| `g` | Gerador de senhas |
| `2` | 2FA do cofre (para desligar, pede o código atual) |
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

## 🛠️ Compilar a partir do código

<p>
  <img src="https://skillicons.dev/icons?i=rust,tauri,html,css,js,githubactions&theme=dark" alt="Rust, Tauri, HTML, CSS, JavaScript, GitHub Actions" />
</p>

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

<details>
<summary><b>🧱 Estrutura do projeto</b></summary>

```
byte-vault/
├── src/                Núcleo (biblioteca + binário TUI/CLI)
│   ├── crypto.rs       Argon2id, XChaCha20-Poly1305, Keyfile
│   ├── vault.rs        Formato e gravação do cofre
│   ├── totp.rs         Códigos 2FA
│   ├── password_gen.rs Gerador de senhas
│   ├── clipboard.rs    Área de transferência com limpeza automática
│   ├── cli.rs · tui.rs Interfaces de terminal
│   └── main.rs · lib.rs
├── src-tauri/          App desktop (Tauri v2)
├── ui/                 Interface do app desktop (HTML, CSS, JS)
└── tests/              Testes do núcleo
```

</details>

### 🚀 Publicar uma versão

1. Atualize `version` em `src-tauri/tauri.conf.json`, `src-tauri/Cargo.toml` e `Cargo.toml`.
2. Crie e envie a tag: `git tag v0.2.0 && git push origin v0.2.0`.
3. O workflow [Release](.github/workflows/release.yml) gera os instaladores de Linux e Windows como artefatos (3 dias). Publique no Byte Code Hub.

## 🔒 Segurança

Veja [SECURITY.md](SECURITY.md) para o desenho criptográfico, o formato do arquivo e o modelo de ameaças. Encontrou uma vulnerabilidade? Siga as instruções de lá.

## 📄 Licença

MIT © [Byte Code Group](https://github.com/Byte-Code-Group)

<br />

<p align="center">
  <a href="https://www.bytecodegroup.com.br"><img src="https://raw.githubusercontent.com/Byte-Code-Group/.github/main/assets/banner-pt.png" width="100%" alt="Byte Code Group — software feito com engenharia" /></a>
</p>
