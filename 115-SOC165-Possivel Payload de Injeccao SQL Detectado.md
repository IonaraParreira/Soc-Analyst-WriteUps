# Investigação de Alerta: SOC165 - Possível Payload de Injeção SQL Detectado

**Plataforma:** LetsDefend  
**Data do Alerta:** 25/02/2022 11:34:32 (+03:00)  
**Alert ID / Event ID:** 115  
**Severidade:** Alta  
**Dificuldade:** Média  
**Técnica MITRE ATT&CK:** T1190 (Exploit Public-Facing Application)  
**Veredito:** Verdadeiro Positivo (True Positive) — Ataque não bem-sucedido  

---

## 1. Visão Geral e Envolvidos
* **Origem (Source IP):** `167.99.169.17` (IP Público / Externo)
* **Destino (Destination IP):** `172.16.17.18` (IP Privado / Interno — `WebServer1001`)
* **Porta de Destino:** `443` (HTTPS)
* **Direção do Tráfego:** Inbound (Internet → Rede da Empresa)
* **Ação do Dispositivo:** Permitida (*Allowed*)
* **Método HTTP:** `GET`

---

## 2. Análise Técnica e Evidências

### 2.1. Reputação e Threat Intelligence
* **IP de origem (`167.99.169.17`):**
  * **VirusTotal:** 2/92 detecções (BitDefender e Dados G marcaram como *Phishing*; alphaMountain.ai como *Suspeito*).
  * **Provedor / ASN:** DigitalOcean, LLC (`AS 14061`) — EUA.
* **IP de destino (`172.16.17.18`):** Endereço privado (RFC 1918), pertencente ao servidor interno `WebServer1001` (`letsdefend.local`, Windows Server 2019). *Não avaliável em ferramentas públicas como o VirusTotal.*

### 2.2. Análise da URL (Decodificação)
* **URL Original:**  
  `https://172.16.17.18/search/?q=%22%20OR%201%20%3D%201%20--%20-`
* **URL Decodificada (URL Decode):**  
  `https://172.16.17.18/search/?q=" OR 1 = 1 -- -`
* **Constatação:** Presença clara de payload clássico de **SQL Injection** (`" OR 1 = 1 -- -`) visando manipular a consulta ao banco de dados no campo de busca.

### 2.3. Análise de Logs e Impacto
Foram identificadas 6 requisições seguidas do IP `167.99.169.17` para o `WebServer1001` na porta `443`. Comparando os registros brutos:
* **Requisição normal (`/`):** Status HTTP `200 OK` | Tamanho: `3547` bytes.
* **Requisição maliciosa (`/search/?q=...`):** Status HTTP **`500 Internal Server Error`** | Tamanho: `948` bytes.
* **Teste planejado?** Não. Nenhum e-mail ou ferramenta de simulação de ataques encontrado.

> **Conclusão de impacto:** Embora o tráfego tenha sido permitido pelo firewall, a resposta `500` com `948` bytes indica que a aplicação retornou erro ao processar o payload, sem evidências de exfiltração de dados ou comprometimento ativo do servidor.

---

## 3. IOCs (Indicadores de Comprometimento)
| Tipo | Valor | Observação |
| :--- | :--- | :--- |
| **IP** | `167.99.169.17` | IP público de origem (DigitalOcean) |
| **URL** | `https://172.16.17.18/search/?q=%22%20OR%201%20%3D%201%20--%20-` | Payload SQLi (`" OR 1 = 1 -- -`) |
| **User-Agent** | `Mozilla/5.0 (Windows NT 6.1; WOW64; rv:40.0) Gecko/20100101 Firefox/40.1` | Navegador/agente reportado no ataque |

---

## 4. Ações Tomadas e Recomendações
* **Contenção (Endpoint):** Não necessária no momento (sem sinais de comprometimento ativo no `WebServer1001`).
* **Bloqueio de rede:** Recomenda-se bloquear o IP `167.99.169.17` no firewall/WAF.
* **Correção na aplicação:** Sanitizar o parâmetro de entrada na rota `/search/` (utilização de consultas parametrizadas / *prepared statements*).
* **Defesa em profundidade:** Ajustar regras do WAF para bloquear payloads de SQL Injection antes que alcancem o servidor web.
* **Escalonamento N2:** Não necessário (pelos critérios do playbook, ataques provenientes da Internet que não tiveram sucesso não exigem escalonamento para o Nível 2).

---

## 5. Lições Aprendidas
* Nem todo alerta tem **hash** (ataques web costumam deixar o rastro direto na URL/payload).
* Reputação baixa no VirusTotal (`2/92`) **não** significa que o tráfego é inofensivo: o que define o veredito é o **comportamento nos logs**.
* **Direção do tráfego** (*Inbound/Outbound/Interno*) é diferente de **Ação tomada** (*Permitido/Bloqueado*).
* Ferramentas públicas como o VirusTotal não conseguem analisar URLs que apontam para **IPs privados**.
