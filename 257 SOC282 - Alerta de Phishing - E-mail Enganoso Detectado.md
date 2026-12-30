# Relatório SOC282 — Alerta de Phishing - E-mail Enganoso Detectado (ID do evento: 257)

<img width="1122" height="462" alt="Captura de tela 2026-12-30 165648" src="https://github.com/user-attachments/assets/ee9ccadb-d314-4786-8aac-2bd4e2288e17" />
<img width="1087" height="481" alt="Captura de tela 2026-12-30 165709" src="https://github.com/user-attachments/assets/85d3ed9e-3885-44b5-b40a-cfb7bdb4bc09" />

---

## 📋 Resumo do Alerta

| Campo | Detalhe |
| :--- | :--- |
| ID do Evento | `257` |
| Regra / Alerta | `SOC282 - Alerta de Phishing - E-mail Enganoso Detectado` |
| Gravidade | `Médio` |
| Data/Hora do Evento | `2024-05-13T09:22:00+03:00` |
| Remetente / Origem | `free@coffeeshooop.com` (`103.80.134.63`) |
| Destinatário | `Felix@letsdefend.io` |
| Assunto / Anexo | `Vale-café grátis` (`free-coffee.zip` + link `"Resgatar agora"`) |
| Servidor Intermediário | `Servidor Exchange` (`172.16.20.3`, porta `25`) — **Não isolar** |
| Host Afetado (Vítima) | `Félix` (`172.16.20.151`, Windows 10) |
| Ação Inicial do Dispositivo | `Permitido` (*E-mail entregue na caixa de entrada*) |
| Veredito Final | **Verdadeiro Positivo** |

> [!TIP]
> **Lembrete de Observação — Identificação do Alerta (5W2H):**
> * **O quê (What)?** E-mail de phishing (`Vale-café grátis`) com link/anexo malicioso (`free-coffee.zip`), execução de `Coffee.exe`, comunicação C2 e reconhecimento local.
> * **Quem (Who)?** Remetente: `free@coffeeshooop.com` (`103.80.134.63`) | Vítima: `Felix@letsdefend.io` (host `Félix`, `172.16.20.151`).
> * **Quando (When)?** Alerta: `2024-05-13T09:22:00+03:00` | Exchange: `03:20:33` | Download: `12:59:44` | Reconhecimento: `13:01:10`–`13:01:30`.
> * **Onde (Where)?** Entregue via `Servidor Exchange` (`172.16.20.3:25`) para a estação `Félix` (`172.16.20.151`, Windows 10).
> * **Por quê (Why)?** Engenharia social (isca de vale-café grátis) para induzir o usuário a baixar e executar payload malicioso.
> * **Como (How)?** `chrome.exe` baixou o `.zip` via AWS S3 → execução de `Coffee.exe` → tráfego C2 (`37.120.233.226:3451`) → comandos de reconhecimento via `cmd.exe`.
> * **Quanto / Impacto (How much)?** 1 endpoint comprometido (`172.16.20.151`), contido e isolado sem impacto no `Servidor Exchange` (`172.16.20.3`).

---

## 🔍 Passo a Passo da Investigação

### 1. Triagem Inicial e Análise do E-mail
Ao assumir o alerta na fila de monitoramento, o primeiro passo foi verificar a entrega da mensagem nos logs de **Exchange** (`2024-05-13 03:20:33`) e na aba **Segurança de E-mail**:

* O e-mail falso com assunto `"Vale-café grátis"` foi enviado por `free@coffeeshooop.com` (IP SMTP `103.80.134.63:45078`) para o `Servidor Exchange` (`172.16.20.3:25`).
* A ação final registrada foi **`Permitido`**, indicando que o filtro não bloqueou a mensagem e ela chegou na caixa de entrada do usuário `Felix@letsdefend.io`.
* No corpo do e-mail foram identificados o link **`"Resgatar agora"`** e o anexo **`free-coffee.zip`**.

<img width="1847" height="553" alt="Captura de tela 2026-12-30 172743" src="https://github.com/user-attachments/assets/3ae0365b-a559-4724-9175-13ba2e867ff8" />
<img width="1912" height="622" alt="Captura de tela 2026-12-30 173210" src="https://github.com/user-attachments/assets/daeebf0c-13f9-4e3b-9fde-06355da0e078" />
<img width="1903" height="727" alt="Captura de tela 2026-12-30 173229" src="https://github.com/user-attachments/assets/d82b08e4-fb4c-4028-8de9-a0e828b99cb5" />
<img width="1867" height="675" alt="Captura de tela 2026-12-30 173253" src="https://github.com/user-attachments/assets/c68081af-3009-489f-a287-c2005f4a070f" />

---

### 2. Análise de Inteligência de Ameaças
Para confirmar a reputação do servidor remetente, o IP SMTP **`103.80.134.63`** foi consultado no **VirusTotal**:

* **Detecção:** **`8/92` fornecedores** de segurança sinalizaram o IP como malicioso/phishing (incluindo BitDefender e Fortinet).
* **Origem / Rede:** `AS 3786` (`LG DACOM Corporation`), localizado na Coreia do Sul (`KR`).

<img width="1912" height="877" alt="Captura de tela 2026-12-30 173439" src="https://github.com/user-attachments/assets/24428f6e-1a5b-409d-9a38-5c4012306c39" />
<img width="1880" height="892" alt="Captura de tela 2026-12-30 173455" src="https://github.com/user-attachments/assets/30ab16a7-8eea-4ff1-a585-40301dc89f7d" />

---

### 3. Análise do Endpoint e Correlação de Logs (Proxy, Firewall e Processos)
Como o e-mail foi entregue, investiguei a estação de trabalho do usuário **`Félix` (`172.16.20.151`, Windows 10)** — e não o `Servidor Exchange` (`172.16.20.3`) — filtrando no **Gerenciamento de Logs** e na **Segurança de Endpoints**:

* **Download do Arquivo (`12:59:44`):** No histórico do navegador e no log de Proxy, o processo `chrome.exe` acessou a URL maliciosa `https://files-ld.s3.us-east-2.amazonaws.com/59cbd215-76ea-434d-93ca-4d6aec3bac98-free-coffee.zip` (ação: `Permitido`).
* **Execução e Comunicação C2 (Firewall):** O binário **`Coffee.exe`** originou tráfego TCP de `172.16.20.151` para o IP externo **`37.120.233.226`** na porta **`3451`** (ação: `Permissão FW`), além de tentativa para `127.0.0.1:3451` (`FW Negar`).
* **Reconhecimento no Host (Processos):** Entre `13:01:10` e `13:01:30`, o `cmd.exe` disparou comandos clássicos de reconhecimento: **`wmic.exe`**, **`net.exe`**, **`tasklist.exe`**, **`ipconfig.exe`** e **`rota.exe`**.

<img width="1901" height="767" alt="Captura de tela 2026-12-30 174205" src="https://github.com/user-attachments/assets/419e7d2f-6687-4a39-8d8b-29a12b9a74cc" />
<img width="1912" height="597" alt="Captura de tela 2026-12-30 174944" src="https://github.com/user-attachments/assets/c40a7fa8-7280-4d55-bead-cd49a281c4b2" />
<img width="1822" height="722" alt="Captura de tela 2026-12-30 175205" src="https://github.com/user-attachments/assets/0abaef5c-0348-4ee1-9164-ac907222b0b5" />
<img width="1876" height="716" alt="Captura de tela 2026-12-30 175224" src="https://github.com/user-attachments/assets/b3c8574f-5b05-4c76-847b-7f2a1c8bcfb5" />


> [!NOTE]
> **Observação**
> É fundamental não confundir os dois IPs internos `172.16.20.x`: o **`172.16.20.3`** é apenas o **`Servidor Exchange`** (o "carteiro" da empresa) e **não deve ser isolado**. Já o **`172.16.20.151`** é o computador do **`Félix`**, onde houve clique, download e execução do malware.

> [!WARNING]
> **Aviso**
> * **Phishing:** E-mail enganoso (`Vale-café grátis`) usando engenharia social para induzir o clique ou abertura de anexo.
> * **Permitido vs. Acessado:** No filtro de e-mail, `Permitido` significa apenas que a mensagem **chegou à caixa de entrada** — a prova de acesso vem dos logs de **Proxy/Navegador** (`chrome.exe`).
> * **C2 (Comando e Controle):** O executável `Coffee.exe` ligou para `37.120.233.226:3451` tentando receber instruções externas.
> * **Reconhecimento:** Os comandos `wmic.exe`, `net.exe`, `tasklist.exe`, `ipconfig.exe` e `rota.exe` servem para mapear o ambiente interno após a infecção.

---

## 🚨 Contenção e Resposta a Incidentes

Diante da confirmação de interação com o phishing, execução do `Coffee.exe` e tentativa de comunicação C2, executei imediatamente o procedimento de contenção:

1. **Exclusão do E-mail Malicioso:** Mensagem removida da caixa de entrada do usuário `Felix@letsdefend.io` diretamente pelo Playbook.
2. **Isolamento do Host:** Ativei a chave de **Contenção (`Host Contained`)** no endpoint **`Félix` (`172.16.20.151`)** para interromper o C2 e evitar movimento lateral (mantendo o `Servidor Exchange` `172.16.20.3` online).
3. **Registro de Artefatos:** Os IoCs identificados foram cadastrados no Playbook para bloqueio preventivo.

<img width="1882" height="672" alt="Captura de tela 2026-12-30 175608" src="https://github.com/user-attachments/assets/7ac20b6a-e5d7-42be-ae8a-789d73f42e4a" />

---

## 📌 Indicadores de Comprometimento (IoCs)

| Tipo | Valor | Descrição / Contexto |
| :--- | :--- | :--- |
| Remetente do e-mail | `free@coffeeshooop.com` | E-mail de phishing |
| Domínio de e-mail | `coffeeshooop.com` | Domínio malicioso do remetente |
| Endereço IP | `103.80.134.63` | Remetente IP SMTP (`8/92` no VirusTotal) |
| Endereço IP | `37.120.233.226` | IP C2 contatado por `Coffee.exe` (porta `3451`) |
| Endereço URL | `https://files-ld.s3.us-east-2.amazonaws.com/59cbd215-76ea-434d-93ca-4d6aec3bac98-free-coffee.zip` | URL maliciosa usada para baixar o anexo |

<img width="1576" height="692" alt="Captura de tela 2026-12-30 183254" src="https://github.com/user-attachments/assets/a6736fab-54af-46d1-bdad-32b48ed492c1" />
<img width="1581" height="652" alt="Captura de tela 2026-12-30 183309" src="https://github.com/user-attachments/assets/0f3d08b3-e357-4d2e-bb41-f586fa4e1d19" />
<img width="1557" height="712" alt="Captura de tela 2026-12-30 183320" src="https://github.com/user-attachments/assets/65856b0d-692f-49fc-9dcf-ce932d113822" />
<img width="1580" height="707" alt="Captura de tela 2026-12-30 183407" src="https://github.com/user-attachments/assets/b4e5c213-5c5e-4843-9f8e-264d8cb4ae73" />

---

## Nota do Analista (sem base64 😉)

Investigação concluída. O alerta SOC282 (EventID 257, severidade Média) foi disparado em 2024-05-13 09:22:00+03:00 devido a um e-mail de phishing com assunto "Vale-café grátis" enviado por free@coffeeshooop.com (IP SMTP 103.80.134.63, AS 3786 / LG DACOM, KR) para Felix@letsdefend.io, contendo o anexo free-coffee.zip e o link "Resgatar agora". No VirusTotal, o IP 103.80.134.63 foi sinalizado por 8/92 fornecedores como malicioso/phishing (ex.: BitDefender, Fortinet). Nos logs de Exchange (2024-05-13 03:20:33), confirmou-se a entrega de 103.80.134.63:45078 para o Servidor Exchange (172.16.20.3:25), com ação final Permitido. A análise da estação de trabalho do usuário Félix (172.16.20.151) confirmou interação com o phishing: às 12:59:44, o processo chrome.exe acessou a URL maliciosa https://files-ld.s3.us-east-2.amazonaws.com/59cbd215-76ea-434d-93ca-4d6aec3bac98-free-coffee.zip para download do arquivo. Os logs de Firewall registraram a execução do binário Coffee.exe com comunicação C2 para o IP 37.120.233.226 na porta 3451 (ação: Permissão FW), além de tentativa para 127.0.0.1:3451 (FW Negar). Na aba de processos do endpoint (13:01:10 a 13:01:30), identificou-se a execução de comandos de reconhecimento via cmd.exe: wmic.exe, net.exe, tasklist.exe, ipconfig.exe e rota.exe. Ações tomadas: e-mail malicioso excluído da caixa de entrada do usuário, artefatos (IOCs) registrados e endpoint Félix (172.16.20.151) isolado via contenção na rede (sem isolar o Servidor Exchange 172.16.20.3). Alerta encerrado como Verdadeiro Positivo.

> [!IMPORTANT]
> **Resumo da Investigação (SOC282 - EventID 257):**
> * **Status:** Verdadeiro Positivo.
> * **Host Afetado:** `Félix` (`172.16.20.151`), Windows 10.
> * **Vetor Inicial:** E-mail de phishing (`Vale-café grátis` de `free@coffeeshooop.com`, SMTP `103.80.134.63`).
> * **Artefato Malicioso:** `free-coffee.zip` (baixado via S3) → execução de `Coffee.exe`.
> * **Comunicação C2:** Tráfego de saída de `172.16.20.151` para `37.120.233.226:3451` (`Permissão FW`).
> * **Ação de Contenção:** E-mail excluído e endpoint `Félix` (`172.16.20.151`) isolado na rede (sem isolar o `Servidor Exchange` `172.16.20.3`).

> [!CAUTION]
> **Recomendações:**
> * **Bloqueio de Perímetro:** Adicionar o domínio `coffeeshooop.com`, os IPs `103.80.134.63` e `37.120.233.226` e a URL do AWS S3 às listas de bloqueio do Firewall, Proxy e gateway de e-mail.
> * **Regras de E-mail:** Revisar filtros anti-phishing para bloquear/quarentenar e-mails com anexos `.zip` suspeitos e domínios recém-criados ou com typosquatting.
> * **Conscientização:** Reforçar treinamentos contra engenharia social e iscas promocionais (como vale-café grátis).
