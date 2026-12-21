# cloakwatch

**Para você, o site está normal. Para o Google, é um cassino.**

O `cloakwatch` detecta *cloaking*: sites invadidos que mostram a página verdadeira para o dono e spam, vírus ou um redirecionamento para o Google, para quem acessa pelo celular ou para quem clica no seu anúncio. É o motivo mais comum de o Google Ads reprovar um site por *"site comprometido"* ou *"software malicioso"* enquanto o dono jura que está tudo certo.

Código aberto, zero dependências. Roda no terminal ou como um Cloudflare Worker gratuito que vigia seus sites de hora em hora.

[Read in English](README.md)

```
npx github:robindns/cloakwatch https://seusite.com.br --lang pt
```

```
cloakwatch v0.1.0  https://seusite.com.br/
🔴 Provavelmente invadido

Visões testadas:
  visitante no computador         200
  celular vindo do Google         302 → remedio-barato.example
  clique no Google Ads (celular)  302 → remedio-barato.example
  celular vindo do Facebook       200  100% igual ao visitante normal
  Googlebot                       200  12% igual ao visitante normal
  AdsBot (robô do Google Ads)     200  12% igual ao visitante normal

Achados:
  🔴 CRÍTICO  Redireciona para outro domínio (https://remedio-barato.example/) só para: celular vindo do Google, clique no Google Ads (celular). É o padrão clássico de site invadido.
  🔴 CRÍTICO  Texto em japonês/chinês aparece só para: Googlebot, AdsBot (robô do Google Ads) (o "Japanese keyword hack").
```

## Por que ele existe: não há nada aberto que faça isso

Pesquisamos antes de construir (dezembro de 2026):

- **Nenhuma ferramenta open source simula o que o Google Ads vê.** No GitHub, "cloaking detection" só traz experimentos acadêmicos com 0 a 4 estrelas e sem atividade real há anos. Nada faz uma visita como AdsBot, como clique de anúncio com `gclid` ou como celular vindo do Google, e compara as respostas.
- **As grandes ferramentas abertas de segurança para WordPress olham para outro lugar.** O [WPScan](https://github.com/wpscanteam/wpscan) (~9,9 mil ★) confere versões e falhas conhecidas; o [php-malware-finder](https://github.com/jvoisin/php-malware-finder) (~1,5 mil ★) escaneia arquivos. Nenhum dos dois olha a página do jeito que o Google e seus visitantes recebem. O maior firewall open source para WordPress que encontramos tem 40 ★ e está parado desde 2023.
- **O resto roda dentro do servidor invadido ou é fechado.** Um plugin de segurança mora no mesmo servidor que o vírus. Os scanners das hospedagens olham arquivos: o da Hostinger, baseado no Monarx, por exemplo, [não escaneia o banco de dados](https://www.hostinger.com/support/6197555-how-to-use-the-malware-scanner-at-hostinger/), e é lá que os redirecionamentos condicionais costumam ficar.

## Por que importa: o que dizem os relatórios de 2026

Do relatório *State of WordPress Security in 2026* da Patchstack (dados de 2025), segundo a cobertura de [wp-content.co](https://wp-content.co/patchstack-wordpress-security-report-2026-vulnerabilities-rises-hosting-defenses-struggles/), [zerotowp](https://zerotowp.com/2026-03-20-patchstack-wordpress-security-report-2026) e [smartrobbie](https://smartrobbie.com.au/wordpress-security-maintenance/):

| | |
|---|---|
| Falhas novas no ecossistema WordPress em 2025 | **11.334** (+42% sobre 2024) |
| Em plugins | **91%** |
| Sem correção quando foram divulgadas | **~46%** |
| Tempo mediano até a primeira tentativa de ataque | **5 horas** |
| Falhas exploradas que as defesas da hospedagem bloquearam | **12%** |

Ou seja: o site é invadido entre uma atualização e outra, e o vírus é feito para se esconder de você:

- ele age **só no celular**, **só para quem vem do Google**, **só na primeira visita** (depois um cookie o esconde) e **nunca para o admin logado** ([Guardian Gaze](https://www.guardiangaze.com/blog/wordpress-redirect-hack/), [Content Guard Pro](https://contentguardpro.com/wordpress-conditional-redirect-malware/));
- o Google confere **toda a cadeia de destino** do anúncio, inclusive scripts e redirecionamentos, e não só a página que você vê ([Sucuri](https://blog.sucuri.net/2024/01/how-to-fix-google-ads-disapproved-due-to-malicious-software.html), [política do Google Ads](https://support.google.com/adspolicy/answer/6020954)).

Você só descobre quando o anúncio para ou o site ganha um alerta vermelho. O `cloakwatch` olha do jeito que eles olham, antes deles.

## Como funciona

Para cada endereço ele faz sete visitas, sem cookies, como:

| Visão | O que imita |
|---|---|
| visitante no computador (duas vezes) | você, o dono; a segunda visita mede a variação natural da página |
| celular vindo do Google | Chrome no Android com origem no Google |
| clique no Google Ads | o mesmo, com `gclid` e `utm_*` no endereço |
| celular vindo do Facebook | Chrome no Android com origem no Facebook |
| Googlebot | o robô de smartphone do Google |
| AdsBot | o robô que o Google Ads manda para conferir a página do anúncio |

Depois compara cada visão com a sua:

- redirecionamentos para outro domínio (HTTP, meta refresh ou JavaScript), registrados salto a salto; ele **para no primeiro salto para fora e nunca carrega o site malicioso**;
- palavras de spam e o "Japanese keyword hack";
- domínios de scripts, iframes escondidos e código ofuscado (`eval(atob(…))`, packers, sequências de char codes) que só algumas visões recebem;
- quanto do texto é igual, medido contra a variação natural entre as suas duas visitas;
- opcionalmente, o Google Safe Browsing.

Um site atrás da Cloudflare ou de um firewall que bloqueia o Googlebot falso aparece como *info*, não como alarme: esses firewalls conferem se o IP é mesmo do Google, que é o comportamento certo.

## Como usar

### Terminal (Node 20+)

```bash
npx github:robindns/cloakwatch https://seusite.com.br --lang pt
npx github:robindns/cloakwatch --file sites.txt --lang pt
npx github:robindns/cloakwatch https://seusite.com.br --json > relatorio.json
```

| Opção | |
|---|---|
| `--json` | relatório completo em JSON |
| `--lang pt\|en` | idioma (padrão: o do sistema) |
| `--safe-browsing-key CHAVE` | também consulta o Google Safe Browsing (ou `GOOGLE_SAFE_BROWSING_KEY`) |
| `--file CAMINHO` | um endereço por linha |
| `--timeout MS` | por requisição, padrão 15000 |

Códigos de saída: `0` limpo ou só avisos, `1` suspeito, `2` provavelmente invadido, `3` não foi possível verificar. Serve para CI ou cron.

### Cloudflare Worker (monitoramento grátis de hora em hora)

```bash
git clone https://github.com/robindns/cloakwatch && cd cloakwatch
# edite SITES e LANG = "pt" no wrangler.toml
npx wrangler secret put WEBHOOK_URL      # Slack, Discord, Google Chat, n8n...
npx wrangler secret put ACCESS_TOKEN     # opcional, libera o /check
npx wrangler deploy
```

De hora em hora ele verifica seus sites e manda um POST para o webhook (`{ text, content, report }`) quando algum parece suspeito. Ligue um namespace KV como `STATE` para ser avisado só quando o veredito mudar. Sob demanda:

```bash
curl -H "Authorization: Bearer $TOKEN" "https://cloakwatch.<voce>.workers.dev/check?url=https://seusite.com.br&format=text"
```

O plano gratuito permite 50 sub-requisições por execução e cada site usa umas 7, então o Worker verifica `BATCH_SIZE` sites (padrão 6) por hora e vai revezando a lista.

## Limites (leia)

- **Cloaking por IP.** Alguns vírus conferem se o IP do visitante é mesmo do Google. Ninguém de fora do Google consegue imitar isso, então esse caso não aparece de fora; use a Inspeção de URL do Search Console.
- **Não executa JavaScript.** Ele lê o HTML e os scripts da página. Um vírus que só age depois que o JavaScript roda, ou que fica num arquivo `.js` externo, só é pego pelos rastros (domínios de script novos, código ofuscado). Um modo com navegador está nos planos.
- **Safe Browsing** é gratuito só para uso não comercial ([termos](https://developers.google.com/safe-browsing/terms)). Para monitoramento pago, use o Google Web Risk.
- Ele detecta, não limpa. Um resultado *provavelmente invadido* significa: limpe o site (arquivos **e** banco de dados), troque as senhas e depois peça a revisão ao Google.

## Próximos passos

- modo com navegador para redirecionamentos feitos só em JavaScript
- plugin para WordPress: firewall que carrega antes do WordPress, verificação de injeções no banco, modo quarentena e página de desbloqueio de emergência
- GitHub Action

## Licença

MIT © Robin Sartorio
