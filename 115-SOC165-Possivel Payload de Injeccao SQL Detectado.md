# Relatório SOC165 — Possível Payload de Injeção SQL Detectado (ID do evento: 115)

<img width="1487" height="556" alt="Captura de tela 2026-12-29 135147" src="https://github.com/user-attachments/assets/111c9276-82eb-4bac-b1e5-ad0843f042fa" />
<img width="1102" height="387" alt="Captura de tela 2026-12-29 135205" src="https://github.com/user-attachments/assets/274ce51d-12f1-4066-b230-85a56b4360ad" />

## 📋 Resumo do Alerta

| Campo | Detalhe |
| :--- | :--- |
| **ID do Evento** | `115` |
| **Regra / Alerta** | `SOC165 - Possível Payload de Injeção SQL Detectado` |
| **Gravidade** | Alta |
| **Dificuldade** | Média |
| **Data/Hora do Evento** | `2022-02-25T11:34:32+03:00` *(25/02/2022 às 11:34:32, UTC+3 — padrão ISO 8601)* |
| **Origem (Atacante)** | `167.99.169.17` (IP Público — DigitalOcean, AS 14061) |
| **Destino (Alvo)** | `WebServer1001` (`172.16.17.18:443`) |
| **Direção do Tráfego** | `Inbound` (Internet → Rede da Empresa) |
| **Ação Inicial do Dispositivo** | Permitido (*Allowed*) |
| **Método HTTP** | `GET` |
| **Técnica MITRE ATT&CK** | `T1190` — *Exploit Public-Facing Application* |
| **Veredito Final** | Verdadeiro Positivo (*True Positive*) — Ataque não bem-sucedido |

---

## 🔍 Passo a Passo da Investigação

### 1. Triagem Inicial e Direção do Tráfego

Ao assumir o alerta na fila de monitoramento (`LetsDefend > Monitoramento > Canal de Investigação`), verifiquei os metadados do evento `115`:

* A requisição partiu do IP público **`167.99.169.17`** com destino ao servidor interno **`WebServer1001`** (`172.16.17.18`, `letsdefend.local`, Windows Server 2019) na porta **`443`** (HTTPS), caracterizando tráfego **`Inbound`** (Internet → Rede da Empresa).
* O campo **Ação do dispositivo** constava como **`Permitido`**, indicando que o firewall/WAF deixou a requisição chegar ao servidor web.
* **Verificação de teste planejado:** Não foi encontrado nenhum e-mail na caixa de correio simulada (`Segurança de e-mail`) nem host de ferramentas de simulação (como Verodin, AttackIQ ou Picus) indicando pentest ou atividade programada.

> [!NOTE]
> **Direção do tráfego ≠ Ação tomada**
> * **Direção do tráfego:** indica o sentido (`Inbound`: fora → dentro / `Outbound`: dentro → fora / `Interno`: dentro → dentro).
> * **Ação tomada:** indica o que o equipamento de segurança fez (`Permitido` ou `Bloqueado`).

---

### 2. Análise de Inteligência de Ameaças (VirusTotal e Threat Intel)

Para validar a reputação da origem, o IP público **`167.99.169.17`** foi pesquisado no **VirusTotal** e na aba **Threat Intel** do LetsDefend:

* **VirusTotal — IP (`167.99.169.17`):** `2/92` motores sinalizaram o IP como malicioso (BitDefender e Dados G marcaram como *Phishing*; alphaMountain.ai como *Suspeito*).
* **Propriedades / Origem:** Hospedado em nuvem da **DigitalOcean, LLC** (`AS 14061`) — EUA.
* **VirusTotal — URL completa (`https://172.16.17.18/search/?q=...`):** retornou **`0/93`** e `Erro ()` com categoria **`endereços IP privados`**, pois ferramentas públicas não têm acesso a redes internas (RFC 1918).
* **Threat Intel (LetsDefend):** Nenhum registro encontrado para o IP/URL (bases como *URLhaus* costumam focar em ameaças mais recentes e URLs públicas de download de malware).

<img width="1906" height="907" alt="Captura de tela 2026-12-29 141313" src="https://github.com/user-attachments/assets/26b47048-efb7-4882-acb9-5018ab8680a4" />
<img width="1897" height="913" alt="Captura de tela 2026-12-29 141332" src="https://github.com/user-attachments/assets/120e2a89-c277-48a7-ab47-2d9de9082fc5" />
<img width="1891" height="891" alt="Captura de tela 2026-12-29 141416" src="https://github.com/user-attachments/assets/de2293da-5d97-4ec0-a275-42b86028d8cf" />
<img width="1893" height="910" alt="Captura de tela 2026-12-29 141434" src="https://github.com/user-attachments/assets/dac935f6-d242-41a0-abed-a9c5179f37a7" />


> [!WARNING]
> **Baixa detecção no VirusTotal ou lista de Threat Intel vazia não inocenta o alerta!**
> Atacantes alugam servidores em nuvem e trocam de IP o tempo todo. O que confirma o veredito é sempre o **comportamento observado nos logs**, e não apenas a pontuação das ferramentas de reputação.

---

### 3. Análise da URL (CyberChef) e Logs de Rede

Na aba **Gerenciamento de Logs** (`LetsDefend > Gerenciamento de Logs`), foram identificadas **6 requisições** seguidas do IP `167.99.169.17` para o `WebServer1001` (`172.16.17.18:443`). Ao decodificar a URL suspeita no **CyberChef** (*URL Decode*):

* **URL Original:** `https://172.16.17.18/search/?q=%22%20OR%201%20%3D%201%20--%20-`
* **URL Decodificada:** `https://172.16.17.18/search/?q=" OR 1 = 1 -- -`
* **User-Agent:** `Mozilla/5.0 (Windows NT 6.1; WOW64; rv:40.0) Gecko/20100101 Firefox/40.1`
* **Comparação dos Registros Brutos:**
  * Requisição normal (`/`): Status HTTP **`200 OK`** | Tamanho: **`3547` bytes**.
  * Requisição maliciosa (`/search/?q=...`): Status HTTP **`500 Internal Server Error`** | Tamanho: **`948` bytes**.

<img width="1916" height="971" alt="image" src="https://github.com/user-attachments/assets/ca27f0e7-da70-4183-b563-5b075ad3cd72" />
<img width="1840" height="737" alt="Captura de tela 2026-12-29 141850" src="https://github.com/user-attachments/assets/1ba27dbf-45f8-4c22-bba3-b9581ee2096b" />
<img width="1916" height="667" alt="Captura de tela 2026-12-29 141559" src="https://github.com/user-attachments/assets/8754604a-e40e-4bb4-bea4-362651e24e80" />
<img width="680" height="375" alt="Captura de tela 2026-12-29 141721" src="https://github.com/user-attachments/assets/0673aece-e3a5-4310-8883-7909c622dd88" />
<img width="680" height="366" alt="Captura de tela 2026-12-29 141740" src="https://github.com/user-attachments/assets/15a8340a-5c25-48ea-b81c-becd70102e5d" />



> [!NOTE]
> **Por que o ataque não foi bem-sucedido?**
> O payload `" OR 1 = 1 -- -` é uma tentativa clássica de **SQL Injection** visando manipular a consulta ao banco de dados no campo de busca. Porém, como o servidor respondeu com **Status `500`** (`948` bytes), isso indica que a aplicação quebrou ao processar a consulta, **sem evidência de exfiltração de dados** ou comprometimento ativo do servidor.

---

## 🚨 Contenção e Resposta a Incidentes

Com a confirmação de que se trata de um ataque real de **SQL Injection** proveniente da internet, porém **não bem-sucedido**, segui o seguinte procedimento no Playbook:

1. **Avaliação de Contenção:** O isolamento (`Host Containment`) do endpoint **`WebServer1001` (`172.16.17.18`)** foi dispensado, pois não houve sinal de comprometimento ativo.
2. **Escalonamento N2:** **Não necessário** — pelos critérios do playbook, ataques provenientes da Internet que não obtiveram sucesso não exigem escalonamento para o Nível 2.
3. **Registro de Artefatos (IOCs):** Os indicadores maliciosos foram documentados no Playbook para bloqueio e referência futura da equipe.

<img width="766" height="667" alt="Captura de tela 2026-12-29 154228" src="https://github.com/user-attachments/assets/61e532da-a550-4d3c-8e54-c4f32f823292" />

---

## 📌 Artefatos Analisados (IOCs Maliciosos)

| Tipo | Valor | Descrição / Contexto |
| :--- | :--- | :--- |
| **Endereço IP** | `167.99.169.17` | IP público de origem (DigitalOcean) que enviou o payload |
| **URL** | `https://172.16.17.18/search/?q=%22%20OR%201%20%3D%201%20--%20-` | Payload de SQL Injection (`" OR 1 = 1 -- -`), HTTP 500 |
| **User-Agent** | `Mozilla/5.0 (Windows NT 6.1; WOW64; rv:40.0) Gecko/20100101 Firefox/40.1` | Agente reportado na requisição maliciosa |

<img width="1556" height="738" alt="Captura de tela 2026-12-29 155528" src="https://github.com/user-attachments/assets/812f8ee3-2431-4b8e-a2b3-4dbfed12195d" />
<img width="1520" height="560" alt="Captura de tela 2026-12-29 155543" src="https://github.com/user-attachments/assets/62822872-f504-4829-b7b1-ee2d53951556" />
<img width="1518" height="723" alt="Captura de tela 2026-12-29 155608" src="https://github.com/user-attachments/assets/f0c699f8-a835-4835-a3d7-1b666cdc674f" />
<img width="1347" height="325" alt="Captura de tela 2026-12-29 155619" src="https://github.com/user-attachments/assets/98214606-570c-40c9-afce-8b91fa8fa7d8" />

---

## 📝 Lições Aprendidas

* **Nem todo alerta tem hash:** ataques web costumam deixar o rastro direto na **URL/payload**.
* **Reputação baixa não significa inofensivo:** `2/92` no VirusTotal (ou lista vazia no Threat Intel) não inocenta um alerta — o que define o veredito é o **comportamento nos logs**.
* **Direção ≠ Ação:** *Inbound/Outbound/Interno* indica o sentido do tráfego; *Permitido/Bloqueado* indica a ação do dispositivo de segurança.
* **IPs privados não são analisáveis publicamente:** ferramentas como VirusTotal e listas de Threat Intel não avaliam endereços internos (RFC 1918), como `172.16.17.18`.
* **Leitura rápida de timestamp (ISO 8601):** `2022-02-25T11:34:32+03:00` → separa na letra **`T`** (`Ano-Mês-Dia` | `Hora:Min:Seg` | `Fuso horário`).

> [!IMPORTANT]
> **Resumo da Investigação (SOC165 - EventID 115):**
> * **Status:** Verdadeiro Positivo (*True Positive*) — ataque não bem-sucedido.
> * **Origem e Alvo:** `167.99.169.17` → `WebServer1001` (`172.16.17.18:443`).
> * **Vetor de Ataque:** Injeção de SQL (*SQL Injection*) na rota `/search/`.
> * **Ação Tomada:** Alerta encerrado sem contenção do servidor e sem escalonamento N2.

> [!CAUTION]
> **Recomendações:**
> * **Bloqueio de Rede:** Bloquear o IP atacante **`167.99.169.17`** no firewall/WAF.
> * **Correção no Código:** Sanitizar o parâmetro de entrada na rota `/search/` (utilização de consultas parametrizadas / *prepared statements*).
> * **Defesa em Profundidade:** Ajustar regras do WAF para bloquear payloads de SQL Injection antes que alcancem o servidor web.

