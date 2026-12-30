# SOC282 - Alerta de Phishing - E-mail Enganoso Detectado

> [!IMPORTANT]
> **Resumo da Investigação (SOC282 - EventID 257):**
> * **Status:** Verdadeiro Positivo (Phishing com execução de malware).
> * **Data/Hora e Severidade:** `2024-05-13T09:22:00+03:00` | Severidade: `Médio`.
> * **Remetente e Destinatário:** `free@coffeeshooop.com` → `Felix@letsdefend.io`.
> * **Assunto e Anexo:** `Vale-café grátis` | Anexo: **`free-coffee.zip`** (e link `"Resgatar agora"`).
> * **Infraestrutura SMTP (Origem):** **`103.80.134.63`** (`AS 3786 / LG DACOM`, KR — `8/92` detecções no VirusTotal como *Phishing/Malicioso*).
> * **Servidor de E-mail (Não isolar):** `Servidor Exchange` (`172.16.20.3`, porta `25`) — apenas recebeu e entregou o e-mail (`Ação Final: Permitido`).
> * **Endpoint Comprometido (Vítima):** **`Félix`** (`172.16.20.151`, Windows 10) — acessou a URL maliciosa no AWS S3 (`chrome.exe`, `12:59:44`), executou **`Coffee.exe`** com comunicação C2 para **`37.120.233.226:3451`** (`Permissão FW`) e disparou comandos de reconhecimento (`wmic.exe`, `net.exe`, `tasklist.exe`, `ipconfig.exe` e `rota.exe` via `cmd.exe`, entre `13:01:10` e `13:01:30`).
> * **Ações Tomadas:** E-mail malicioso excluído da caixa de entrada do usuário, artefatos (IOCs) registrados no Playbook e endpoint **`Félix` (`172.16.20.151`)** isolado via contenção na rede. Alerta encerrado como Verdadeiro Positivo.

---

## 1. Identificação do Alerta (5W2H)

| Campo | Detalhe |
| :--- | :--- |
| **O quê (What)?** | E-mail de phishing (`Vale-café grátis`) com link/anexo malicioso (`free-coffee.zip`), download e execução do malware `Coffee.exe`, comunicação C2 e reconhecimento local. |
| **Quem (Who)?** | Remetente: `free@coffeeshooop.com` (`103.80.134.63`) \| Vítima: `Felix@letsdefend.io` (host `Félix`, `172.16.20.151`). |
| **Quando (When)?** | Alerta: `2024-05-13T09:22:00+03:00` \| Log Exchange: `2024-05-13 03:20:33` \| Download: `12:59:44` \| Reconhecimento: `13:01:10`–`13:01:30`. |
| **Onde (Where)?** | Entregue via `Servidor Exchange` (`172.16.20.3:25`) para a estação `Félix` (`172.16.20.151`, Windows 10). |
| **Por quê (Why)?** | Engenharia social (isca de vale-café grátis) para induzir o usuário a baixar e executar payload malicioso com comunicação externa C2. |
| **Como (How)?** | `chrome.exe` baixou o `.zip` via AWS S3 → execução de `Coffee.exe` → tentativa TCP C2 (`37.120.233.226:3451`) → comandos de reconhecimento via `cmd.exe`. |
| **Quanto / Impacto (How much)?** | 1 estação de trabalho comprometida (`172.16.20.151`), contida e isolada da rede sem impacto no `Servidor Exchange` (`172.16.20.3`). |

---

## 2. Linha do Tempo e Correlação de Evidências

1. **Entrega do E-mail (Logs de Exchange e Segurança de E-mail):**
   * `2024-05-13 03:20:33` — Conexão SMTP de `103.80.134.63:45078` para o `Servidor Exchange` (`172.16.20.3:25`).
   * Mensagem `Vale-café grátis` de `free@coffeeshooop.com` para `Felix@letsdefend.io` com `Ação Final: Permitido`, contendo o link `"Resgatar agora"` e o anexo `free-coffee.zip`.
2. **Análise de Reputação (VirusTotal):**
   * O IP SMTP `103.80.134.63` (`AS 3786 / LG DACOM Corporation`, KR) foi sinalizado por `8/92` fornecedores como malicioso/phishing (incluindo BitDefender e Fortinet).
3. **Acesso e Download (Histórico do Navegador e Proxy):**
   * `2024-05-13 12:59:44` — No host `Félix` (`172.16.20.151`), o `chrome.exe` acessou `https://files-ld.s3.us-east-2.amazonaws.com/59cbd215-76ea-434d-93ca-4d6aec3bac98-free-coffee.zip` (`Permitido`).
4. **Execução e Comunicação C2 (Logs de Firewall):**
   * O binário `Coffee.exe` originou tráfego TCP de `172.16.20.151` para `37.120.233.226:3451` (`Permissão FW`), além de tentativa para `127.0.0.1:3451` (`FW Negar`).
5. **Reconhecimento no Host (Aba Processos):**
   * Entre `13:01:10` e `13:01:30`, o `cmd.exe` disparou: `wmic.exe`, `net.exe`, `tasklist.exe`, `ipconfig.exe` e `rota.exe`.

---

## 3. Distinção de Ativos e Contenção

* **`172.16.20.3` (`Servidor Exchange` — Windows Server 2012):** **Não isolar.** Apenas intermediou a entrega do e-mail.
* **`172.16.20.151` (`Félix` — Windows 10):** **Isolado (Contenção ativada).** Estação onde ocorreu o download, execução do `Coffee.exe` e reconhecimento local.
* **E-mail malicioso:** Excluído da caixa de entrada do usuário pelo Playbook.

---

## 4. Artefatos / IOCs Registrados

| Tipo | Valor | Comentário |
| :--- | :--- | :--- |
| Remetente do e-mail | `free@coffeeshooop.com` | E-mail de phishing |
| Domínio de e-mail | `coffeeshooop.com` | Domínio malicioso do remetente |
| Endereço IP | `103.80.134.63` | Remetente IP SMTP (`8/92` no VirusTotal) |
| Endereço IP | `37.120.233.226` | IP C2 contatado por `Coffee.exe` (porta `3451`) |
| Endereço URL | `https://files-ld.s3.us-east-2.amazonaws.com/59cbd215-76ea-434d-93ca-4d6aec3bac98-free-coffee.zip` | URL maliciosa usada para baixar o anexo |

---

## 5. Nota do Analista

> Investigação concluída. O alerta SOC282 (EventID 257, severidade Média) foi disparado em 2024-05-13 09:22:00+03:00 devido a um e-mail de phishing com assunto "Vale-café grátis" enviado por free@coffeeshooop.com (IP SMTP 103.80.134.63, AS 3786 / LG DACOM, KR) para Felix@letsdefend.io, contendo o anexo free-coffee.zip e o link "Resgatar agora". No VirusTotal, o IP 103.80.134.63 foi sinalizado por 8/92 fornecedores como malicioso/phishing (ex.: BitDefender, Fortinet). Nos logs de Exchange (2024-05-13 03:20:33), confirmou-se a entrega de 103.80.134.63:45078 para o Servidor Exchange (172.16.20.3:25), com ação final Permitido. A análise da estação de trabalho do usuário Félix (172.16.20.151) confirmou interação com o phishing: às 12:59:44, o processo chrome.exe acessou a URL maliciosa https://files-ld.s3.us-east-2.amazonaws.com/59cbd215-76ea-434d-93ca-4d6aec3bac98-free-coffee.zip para download do arquivo. Os logs de Firewall registraram a execução do binário Coffee.exe com comunicação C2 para o IP 37.120.233.226 na porta 3451 (ação: Permissão FW), além de tentativa para 127.0.0.1:3451 (FW Negar). Na aba de processos do endpoint (13:01:10 a 13:01:30), identificou-se a execução de comandos de reconhecimento via cmd.exe: wmic.exe, net.exe, tasklist.exe, ipconfig.exe e rota.exe. Ações tomadas: e-mail malicioso excluído da caixa de entrada do usuário, artefatos (IOCs) registrados e endpoint Félix (172.16.20.151) isolado via contenção na rede (sem isolar o Servidor Exchange 172.16.20.3). Alerta encerrado como Verdadeiro Positivo.
