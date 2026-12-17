# Relatório SOC145 — Ransomware detectado: ab.exe (ID do evento: 92)

<img width="1445" height="546" alt="Captura de tela 2026-12-17 153818" src="https://github.com/user-attachments/assets/c3db5d35-e7dd-429f-bb72-5487e1e1cb95" />
<img width="665" height="220" alt="Captura de tela 2026-12-17 153827" src="https://github.com/user-attachments/assets/a61354c3-639c-40af-ba15-204c9133465b" />

## 📋 Resumo do Alerta

| Campo | Detalhe |
| :--- | :--- |
| **ID do Evento** | `92` |
| **Regra / Alerta** | `SOC145 - Ransomware detectado` |
| **Gravidade** | Crítico |
| **Data/Hora do Evento** | `2021-05-23 19:32:16+03:00` |
| **Host Afetado** | `MarkPRD` ( `172.16.17.88` ) |
| **Usuário Principal** | `MarkGuna` |
| **Nome do Arquivo** | `ab.exe` ( `775,50 KB` ) |
| **Hash MD5** | `0b486fe0503524cfe4726a4022fa6a68` |
| **Hash SHA-256** | `1228d0f04f0ba82569fc1c0609f9fd6c377a91b9ea44c1e7f9f84b2b90552da2` |
| **Ação Inicial do Dispositivo** | Permitido ( *Allowed* ) |
| **Técnica MITRE ATT&CK** | `T1204` — Execução pelo Usuário (*User Execution*) |
| **Veredito Final** | Verdadeiro Positivo |

---

## 🔍 Passo a Passo da Investigação

### 1. Triagem Inicial e Estado de Quarentena

Ao assumir o alerta na fila de monitoramento (`LetsDefend > Monitoramento > Canal de Investigação`), verifiquei os metadados do evento `92`:

* O arquivo executavel **`ab.exe`** (`775,50 KB`, MD5 `0b486fe0503524cfe4726a4022fa6a68`) foi identificado no endpoint **`MarkPRD`** (`172.16.17.88`) às `2021-05-23 19:32:16+03:00`.
* O campo **Ação do dispositivo** constava como **`Permitido`**, indicando que o arquivo **não** foi bloqueado nem colocado em quarentena automaticamente pela solução de proteção do endpoint.
* Na aba **Segurança de Endpoint**, identifiquei o host **`MarkPRD`** (`Windows 10`, `64 bits`, domínio `VamosDefender`, usuário principal `MarkGuna`), com a contenção inicialmente **desativada**.

> [!NOTE]
> **Por que o Indicador de Ameaça foi classificado como `Outro` no Playbook?**
> * As demais opções do Playbook não descrevem diretamente a evidência encontrada neste alerta: não há indício de persistência na inicialização automática do sistema, nem evidência de desativação ou mau funcionamento do antivírus, e tampouco registros de tráfego de saída na data exata do alerta (`2021-05-23`).
> * Como o evento foi disparado pela execução direta de um **Ransomware** (`ab.exe` / `avaddon`, detectado por `43/53` motores no VirusTotal) com ação **`Permitido`**, a opção **`Outro`** é a que representa com maior precisão a natureza do incidente.

---

### 2. Análise de Inteligência de Ameaças (VirusTotal)

Para verificar a reputação do binário `ab.exe`, o hash MD5 `0b486fe0503524cfe4726a4022fa6a68` foi submetido ao **VirusTotal**:

* **Taxa de Detecção:** **43 de 53** motores de segurança sinalizaram o arquivo como malicioso (`CrowdStrike Falcon`, `Fortinet`, `ClamAV`, `Emsisoft`, `Cynet`, `Avira`, `GData`, entre outros).
* **Pontuação da Comunidade:** **`-138`** (extremamente negativa).
* **Propriedades e Identificação:**
  * **MD5:** `0b486fe0503524cfe4726a4022fa6a68`
  * **SHA-1:** `297dea71d489768ce45d23b0f8a45424b469ab00`
  * **SHA-256:** `1228d0f04f0ba82569fc1c0609f9fd6c377a91b9ea44c1e7f9f84b2b90552da2`
  * **Família / Rótulo Popular:** `ransomware.avaddon/delshad` (nome de arquivo associado: `taskhost.exe`).
  * **Tipo de Arquivo:** `Win32 EXE` (`775,50 KB`), com comportamentos típicos de evasão e reconhecimento (`calls-wmi`, `detectar-depurar-ambiente`, `verifica-bus-usb`, `verifica-adaptadores-de-rede`).

<img width="1911" height="960" alt="Captura de tela 2026-12-17 154201" src="https://github.com/user-attachments/assets/93285663-ad78-4b48-910c-f2a3714facec" />
<img width="1917" height="865" alt="Captura de tela 2026-12-17 154216" src="https://github.com/user-attachments/assets/00d15e7e-7daf-4425-99d3-236273c7b483" />

---

### 3. Correlação Temporal e Logs de Rede (Proxy)

Na aba **Gerenciamento de Logs** (`LetsDefend > Gerenciamento de Logs`), filtrei pelo IP `172.16.17.88` para verificar o tráfego de rede do host `MarkPRD`:

* **Na data do alerta (`2021-05-23`):** Não foram encontrados registros de tráfego de rede confirmando comunicação com servidor de Comando e Controle (C2) específico deste incidente.
* **Histórico anterior suspeito identificado no mesmo host:**
  * **`2021-04-04 17:10:10` (Proxy):** O processo `powershell.exe` (iniciado pelo documento pai **`BAL_GB9684140238GE.doc`**, MD5 `ac596d282e2f9b1501d66fce5a451f00`) realizou uma requisição `GET` externa para `http://thuening.de/cgi-bin/uo9wm/` (`192.64.119.190:80`), com ação **Permitida**.
  * **`2020-08-29 17:09:22` (Proxy):** O processo `chrome.exe` (iniciado pelo processo pai `explorer.exe`, MD5 `8b88ebbb05a0e56b7dcc708498c02b3e`) realizou uma requisição `GET` para `http://nuangaybantiep.xyz` (`81.169.145.105:80`), com ação **Permitido**.

<img width="1917" height="832" alt="Captura de tela 2026-12-17 155920" src="https://github.com/user-attachments/assets/b18281b3-da5d-4031-a10d-38854b40c567" />
<img width="632" height="341" alt="Captura de tela 2026-12-17 160221" src="https://github.com/user-attachments/assets/1152b6dd-731f-4c7f-87a3-6348263878bb" />
<img width="661" height="351" alt="Captura de tela 2026-12-17 160239" src="https://github.com/user-attachments/assets/da922709-3fda-4750-b8b4-4eb0b78326ca" />


> [!NOTE]
> A ausência de logs de rede na data exata do alerta (`2021-05-23`) não descarta a infecção. Como o hash MD5 `0b486fe0503524cfe4726a4022fa6a68` foi amplamente classificado como **Ransomware Avaddon** (`43/53` no VirusTotal) e a ação do dispositivo foi **Permitido**, o incidente é confirmado como **Verdadeiro Positivo**.

> [!WARNING]
> * **Ransomware em Execução Sem Quarentena:** O status `Permitido` indica que a ameaça não foi contida automaticamente na camada de endpoint, elevando o risco de criptografia de arquivos e movimentação lateral.
> * **Vetor de Infecção / Histórico do Host:** O registro anterior de um documento `.doc` (`BAL_GB9684140238GE.doc`) invocando `powershell.exe` para download externo (`http://thuening.de/cgi-bin/uo9wm/`) reforça que o endpoint já apresentava sinais de exposição ou comprometimento prévio.
> * **C2 (Comando e Controle):** Apesar de não haver registro de acesso a C2 na data `2021-05-23`, o isolamento do host continua sendo obrigatório para impedir qualquer comunicação futura ou propagação na rede interna.

---

## 🚨 Contenção e Resposta a Incidentes

Com a comprovação de que o executável `ab.exe` é o **Ransomware Avaddon** (**Verdadeiro Positivo**), executei o seguinte procedimento:

1. **Contenção do Endpoint:** Ativei imediatamente o isolamento de rede (**`Host Contained`**) no endpoint `MarkPRD` (`172.16.17.88`) pela aba **Segurança de Endpoint** para impedir movimentação lateral e exfiltração/comunicação externa.
2. **Registro de Artefatos:** Os hashes do ransomware (`MD5`, `SHA-1` e `SHA-256`), o IP do host comprometido e os IOCs correlacionados dos logs de Proxy foram documentados no Playbook para bloqueio e monitoramento contínuo.

<img width="1880" height="866" alt="Captura de tela 2026-12-17 160038" src="https://github.com/user-attachments/assets/e4bd54d2-2626-463a-be81-7ec6c85f46a6" />

---

## 📌 Artefatos Analisados (Maliciosos / Verdadeiro Positivo)

| Tipo | Valor | Descrição / Contexto |
| :--- | :--- | :--- |
| **MD5** | `0b486fe0503524cfe4726a4022fa6a68` | Hash MD5 do ransomware `ab.exe` / `taskhost.exe` (Avaddon — VirusTotal: 43/53) |
| **SHA-1** | `297dea71d489768ce45d23b0f8a45424b469ab00` | Hash SHA-1 do ransomware `ab.exe` (Avaddon) |
| **SHA-256** | `1228d0f04f0ba82569fc1c0609f9fd6c377a91b9ea44c1e7f9f84b2b90552da2` | Hash SHA-256 do ransomware `ab.exe` (Avaddon) |
| **IP Address** | `172.16.17.88` | IP interno do host afetado (`MarkPRD` — isolado em contenção) |
| **MD5** | `ac596d282e2f9b1501d66fce5a451f00` | Hash MD5 do documento suspeito `BAL_GB9684140238GE.doc` (Proxy anterior) |
| **URL** | `http://thuening.de/cgi-bin/uo9wm/` | URL externa acessada por `powershell.exe` a partir do `.doc` (Proxy anterior) |
| **URL** | `http://nuangaybantiep.xyz` | URL suspeita acessada por `chrome.exe` no host `MarkPRD` (Proxy anterior) |

---
<img width="1526" height="702" alt="Captura de tela 2026-12-17 162350" src="https://github.com/user-attachments/assets/9e952fb9-f734-4052-97a1-5ec1f969da79" />
<img width="1513" height="701" alt="Captura de tela 2026-12-17 162411" src="https://github.com/user-attachments/assets/4e064595-599e-46ed-a76f-2ae9ba7af7c6" />
<img width="1430" height="336" alt="Captura de tela 2026-12-17 162423" src="https://github.com/user-attachments/assets/17b6dae5-db14-4f41-b222-3adc14a56e96" />

> [!IMPORTANT]
> **Resumo da Investigação (SOC145 - EventID 92):**
> * **Status:** Verdadeiro Positivo (`100%` de acerto no Playbook / `15` pontos).
> * **Host e IP:** `MarkPRD` (`172.16.17.88`) — usuário `MarkGuna`.
> * **Artefato Analisado:** `ab.exe` / `taskhost.exe` (`775,50 KB`, MD5 `0b486fe0503524cfe4726a4022fa6a68`).
> * **Reputação e Correlação:** `43/53` motores sinalizaram como **Ransomware Avaddon** no VirusTotal; sem tráfego C2 registrado na data do alerta (`2021-05-23`), mas com histórico suspeito prévio de `BAL_GB9684140238GE.doc` $\rightarrow$ `powershell.exe` e acesso a `nuangaybantiep.xyz`.
> * **Ação Tomada:** Host `MarkPRD` isolado via Contenção (`Host Contained`) e alerta encerrado como Verdadeiro Positivo.

> [!CAUTION]
> **Recomendações**
> * **Erradicação e Análise Forense:** Escalonar o incidente para a equipe de resposta a incidentes (CSIRT/Tier 2) realizar análise forense completa, remoção do ransomware e verificação de persistência no host `MarkPRD`.
> * **Redefinição de Credenciais:** Realizar o reset imediato da senha do usuário `MarkGuna` e revisar permissões associadas.
> * **Verificação de Backups e Varredura na Rede:** Validar a integridade dos backups e buscar em todos os demais endpoints os hashes e URLs documentados acima.
