# Relatório SOC119 — Proxy: Arquivo executável malicioso detectado (ID do evento: 83)

<img width="1570" height="647" alt="Captura de tela 2026-12-16 101439" src="https://github.com/user-attachments/assets/ffd2b932-7d86-4bdf-b5a0-600699b3f9d7" />


## 📋 Resumo do Alerta

| Campo | Detalhe |
| :--- | :--- |
| **ID do Evento** | `83` |
| **Regra / Alerta** | `SOC119 - Proxy - Arquivo executável malicioso detectado` |
| **Gravidade** | Média |
| **Data/Hora do Evento** | `2021-03-21 13:02:11+03:00` |
| **Host Afetado** | `SusieHost` ( `172.16.17.5` ) |
| **Usuário Principal** | `Susie` |
| **URL Solicitada** | `https://www.win-rar.com/postdownload.html?&L=0&Version=32bit` |
| **Domínio / IP de Destino** | `win-rar.com` ( `51.195.68.163` ) |
| **Ação Inicial do Dispositivo** | Permitido ( *Allowed* ) |
| **Técnica MITRE ATT&CK** | `T1204` — Execução pelo Usuário (*User Execution*) |
| **Veredito Final** | Falso Positivo |

---

## 🔍 Passo a Passo da Investigação

### 1. Triagem Inicial e Análise do Endpoint

Ao assumir o alerta na fila de monitoramento (`LetsDefend > Monitoramento > Canal de Investigação`), o primeiro passo foi inspecionar o host de origem (`SusieHost` — `172.16.17.5`) na aba **Segurança de Endpoint**:

* O sistema operacional identificado foi **Windows 10 (64 bits)**, associado ao usuário principal `Susie2020` no domínio `LetsDefend`.
* Nas abas **Processos** e **Histórico do navegador** (`LetsDefend > Segurança de Endpoint > SusieHost`), o agente local constava como **`Agent Down`**, sem registros de processos ativos ou histórico de navegação capturados localmente.
* Diante da indisponibilidade do agente no endpoint, a investigação prosseguiu pela correlação de logs de rede e inteligência de ameaças.

<img width="1803" height="782" alt="Captura de tela 2026-12-16 103605" src="https://github.com/user-attachments/assets/64b783c8-d158-4bfe-9e75-bf89c3f5e4b7" />
<img width="1362" height="328" alt="Captura de tela 2026-12-16 113141" src="https://github.com/user-attachments/assets/b2429c8c-d485-4f9c-8b31-ff5f9731f992" />
<br></br>

> [!NOTE]
> **Por que o Indicador de Ameaça foi classificado como `Outro` no Playbook?**
> * Como o alerta foi disparado por uma regra de **Proxy** sobre uma solicitação para a página oficial de download do WinRAR (`https://www.win-rar.com/postdownload.html?&L=0&Version=32bit`, IP `51.195.68.163`) — posteriormente confirmada como **Falso Positivo** —, as demais opções do Playbook não se aplicam diretamente: não se trata de tráfego de saída desconhecido ou inesperado, não há indício de mau funcionamento/desativação do antivírus, e tampouco serviço malicioso configurado na inicialização automática do sistema.
> * Por ser uma detecção de URL/download via Proxy descartada como legítima, a opção **`Outro`** é a que representa com maior precisão a triagem deste incidente.

---

### 2. Correlação de Logs de Rede (Proxy)

Na aba **Gerenciamento de Logs** (`LetsDefend > Gerenciamento de Logs > CRU > Registro Bruto`), filtrei pelo IP interno `172.16.17.5` para examinar o registro bruto da comunicação capturada pelo Proxy na data do incidente (`2021-03-21 07:02:24`):

* **Origem e Destino:** `172.16.17.5:43213` $\rightarrow$ `51.195.68.163:443` (HTTPS).
* **Processo Origem:** `chrome.exe`, iniciado pelo processo pai legítimo do sistema operacional `explorer.exe` (MD5 `8b88ebbb05a0e56b7dcc708498c02b3e`).
* **Requisição HTTP:** Método `GET` para a URL `https://www.win-rar.com/postdownload.html?&L=0&Version=32bit`, com ação `Permitido`.
* **Conclusão de rede:** O tráfego foi gerado manualmente pela própria usuária navegando pelo Google Chrome, sem indícios de scripts ocultos, PowerShell ou automação maliciosa.

<img width="1880" height="552" alt="Captura de tela 2026-12-16 113525" src="https://github.com/user-attachments/assets/b1586070-ab7f-42eb-8145-0dbc117e5121" />
<img width="613" height="383" alt="Captura de tela 2026-12-16 113617" src="https://github.com/user-attachments/assets/7daa64c1-850f-4d48-9615-9e287150785f" />

---

### 3. Análise de Inteligência de Ameaças (VirusTotal)

Para validar a legitimidade do site acessado, a URL completa (`https://www.win-rar.com/postdownload.html?&L=0&Version=32bit`), o domínio `www.win-rar.com` e o IP de serviço `51.195.68.163` foram submetidos ao **VirusTotal**:

* **Detecção:** **0 de 93** fornecedores de segurança classificaram a URL como maliciosa (100% limpa).
* **Categorização e Histórico:** Classificada oficialmente como *Computadores e Software / Tecnologia da Informação* (BitDefender, Sophos, Forcepoint, Google), correspondente à página legítima de pós-download do utilitário **WinRAR**.

<img width="1907" height="934" alt="Captura de tela 2026-12-16 114141" src="https://github.com/user-attachments/assets/a60eac34-be6b-4741-ad79-8e61fbfce460" />

> [!NOTE]
> O alerta foi disparado preventivamente pelo Proxy porque a URL contém parâmetros relacionados ao download de um executável de instalação (`Version=32bit`), mas a verificação de reputação e a análise do processo de origem confirmaram tratar-se do site oficial do WinRAR.

> [!WARNING]
> * **Falso Positivo:** É quando uma ferramenta de segurança dispara um alerta para uma atividade legítima e segura (neste caso, o download do WinRAR no site oficial).
> * **Proxy:** É o servidor intermediário que controla e registra o acesso à internet dos usuários dentro da rede corporativa.
> * **Agente Down (*Agent Down*):** Indica que o sensor de monitoramento local estava offline no endpoint no momento do evento, exigindo que o analista valide o incidente pelos logs de rede (Proxy/Firewall).
> * **Processo Pai (`explorer.exe` $\rightarrow$ `chrome.exe`):** Mostra que o navegador foi aberto diretamente pela interface gráfica do Windows pelo próprio usuário, descartando execução automatizada por malware.

---

## 🚨 Contenção e Resposta a Incidentes

Com a comprovação de que o acesso à URL oficial do WinRAR representa uma atividade benigna (**Falso Positivo**), executei o seguinte procedimento:

1. **Avaliação de Isolamento do Host:** O isolamento de rede (*Host Containment*) no endpoint `SusieHost` (`172.16.17.5`) foi dispensado, pois não houve ameaça nem comprometimento.
2. **Documentação de Artefatos:** A URL, o domínio e o IP analisados foram registrados no Playbook como indicadores legítimos para manter rastreabilidade da triagem.

---

## 📌 Artefatos Analisados (Benignos / Falso Positivo)

| Tipo | Valor | Descrição / Contexto |
| :--- | :--- | :--- |
| **URL** | `https://www.win-rar.com/postdownload.html?&L=0&Version=32bit` | Página oficial de pós-download do WinRAR (VirusTotal: 0/93) |
| **Domínio** | `win-rar.com` | Domínio oficial do software WinRAR — Falso Positivo |
| **Endereço IP** | `51.195.68.163` | Servidor oficial hospedeiro do WinRAR |

---
<img width="1579" height="672" alt="Captura de tela 2026-12-16 115336" src="https://github.com/user-attachments/assets/e3a16762-3228-47e1-9c3f-968bdaea4f82" />
<img width="1551" height="322" alt="Captura de tela 2026-12-16 115359" src="https://github.com/user-attachments/assets/18003376-e0f3-4f83-bf1f-cfa8f7c226e9" />
<img width="1555" height="291" alt="Captura de tela 2026-12-16 115413" src="https://github.com/user-attachments/assets/61fea99b-f385-4322-bb4c-6d910febd899" />


> [!IMPORTANT]
> **Resumo da Investigação (SOC119 - EventID 83):**
> * **Status:** Falso Positivo (`100%` de acerto no Playbook).
> * **Host e Usuário:** `SusieHost` (`172.16.17.5`), usuária `Susie`.
> * **Atividade Identificada:** Acesso legítimo via `chrome.exe` (processo pai `explorer.exe`) à página oficial de pós-download do WinRAR (`https://www.win-rar.com/postdownload.html?&L=0&Version=32bit`).
> * **Reputação:** URL, domínio (`win-rar.com`) e IP (`51.195.68.163`) validados no VirusTotal com **0/93 detecções**.
> * **Ação Tomada:** Alerta encerrado como Falso Positivo sem necessidade de contenção.

> [!CAUTION]
> **Recomendações**
> * **Verificação do Agente EDR:** Verificar o motivo do status `Agent Down` no endpoint `SusieHost` (`172.16.17.5`) e restabelecer o serviço para garantir telemetria completa de processos e histórico local.
> * **Ajuste Fino de Regras (Tuning):** Avaliar a criação de exceção controlada ou ajuste de severidade no Proxy para downloads provenientes do domínio oficial `win-rar.com` (ou padronizar a distribuição do WinRAR via catálogo interno de software aprovado).
