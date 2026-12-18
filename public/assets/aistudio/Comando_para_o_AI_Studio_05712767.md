TAREFA OBRIGATÓRIA E FINAL — AEGIS AI: registrar a VPN no workflow e ENVIAR ao GitHub

Você é o desenvolvedor do AEGIS AI neste projeto do AI Studio. Na tarefa anterior você confirmou a integração da VPN, mas NÃO enviou as alterações ao GitHub. Verificação feita no repositório hphevert-alt/Detector-de-Hacker-IA: o último commit continua sendo 0f0f745 e o arquivo .github/workflows/build-apk.yml NÃO contém o registro do serviço de VPN. Sem esse registro, o APK gerado não consegue ligar a VPN no Android. Corrija isso agora, executando TODOS os passos abaixo, nesta ordem, sem pular nenhum.

PASSO 1 — Edite o arquivo .github/workflows/build-apk.yml
No bloco Python que edita o AndroidManifest.xml, logo depois da linha `app.append(svc)`, insira exatamente este bloco, com a mesma indentação das linhas vizinhas:

              vpn_name = 'com.hevertpereira.aegisai.AegisVpnService'
              has_vpn = any(
                  s.attrib.get(f'{{{ANDROID_NS}}}name') == vpn_name
                  for s in app.findall('service')
              )
              if not has_vpn:
                  vpn = ET.Element('service')
                  vpn.set(f'{{{ANDROID_NS}}}name', vpn_name)
                  vpn.set(f'{{{ANDROID_NS}}}enabled', 'true')
                  vpn.set(f'{{{ANDROID_NS}}}exported', 'true')
                  vpn.set(f'{{{ANDROID_NS}}}permission', 'android.permission.BIND_VPN_SERVICE')
                  vpn.set(f'{{{ANDROID_NS}}}foregroundServiceType', 'dataSync')
                  intent_filter = ET.SubElement(vpn, 'intent-filter')
                  action = ET.SubElement(intent_filter, 'action')
                  action.set(f'{{{ANDROID_NS}}}name', 'android.net.VpnService')
                  app.append(vpn)

Não altere mais nada nesse arquivo. Não remova o registro do AegisBackgroundService.

PASSO 2 — Confira os arquivos nativos (já existem, não recrie)
Confirme que existem em native-android/: AegisVpnService.java, AegisVpnBridge.java, MainActivity.java, AegisBackgroundPlugin.java e AegisBackgroundService.java. Se algum estiver faltando ou diferente do repositório, restaure a partir do repositório. Não substitua esses arquivos por versões em Kotlin.

PASSO 3 — Valide localmente
Rode o build web (vite build) e a checagem de tipos (tsc --noEmit). Rode também o script Python do workflow contra um AndroidManifest.xml de exemplo e mostre que o serviço com.hevertpereira.aegisai.AegisVpnService aparece no manifesto gerado, com permission BIND_VPN_SERVICE e intent-filter android.net.VpnService.

PASSO 4 — ENVIE AO GITHUB (passo que faltou da outra vez)
Use a integração Save to GitHub / Push to GitHub deste AI Studio para enviar TODAS as alterações para o repositório hphevert-alt/Detector-de-Hacker-IA, branch main, com a mensagem de commit: "ci: registrar AegisVpnService no AndroidManifest do APK".
Se a integração de envio não estiver disponível neste ambiente, diga isso explicitamente na resposta, sem afirmar que enviou. Nesse caso, entregue o conteúdo COMPLETO e final do arquivo .github/workflows/build-apk.yml em um bloco de código copiável, para colagem manual no GitHub.

PASSO 5 — Confirme o resultado
Na resposta final, informe obrigatoriamente:
1. Se o envio ao GitHub foi concluído ou não, e o hash/mensagem do novo commit, se houver.
2. Que o workflow "Gerar APK Android (AEGIS AI)" será disparado pelo push e onde baixar o artefato AEGIS-AI-Android-APK na aba Actions.
3. Como testar no celular: abrir o app, ligar a vigilância, aceitar o diálogo oficial de permissão de VPN do Android e confirmar o ícone de VPN na barra de status e a notificação "AEGIS AI - Escudo DNS ativo".

RESTRIÇÕES
- Não remova nem simplifique funcionalidades existentes.
- Não exponha nem altere a chave Pix de doação presente no código.
- VPN 100% local, sem servidores externos, sem coleta de dados.
- Responda em português (pt-BR), de forma direta e verificável. Não afirme que algo foi enviado, compilado ou testado se isso não aconteceu de fato neste ambiente.
