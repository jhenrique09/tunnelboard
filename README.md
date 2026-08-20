# VPN Hub

O VPN Hub é um concentrador local de VPNs criado para permitir que várias conexões
de clientes permaneçam ativas ao mesmo tempo, sem instalar cada cliente ou perfil
diretamente no sistema operacional e sem deixar uma VPN interferir nas demais.

Cada conexão roda em um projeto Compose isolado, com um container só: o agente dentro
da imagem do driver serve o endpoint SOCKS5 e programa o kill switch. Apenas o proxy é
publicado no loopback do host. Um processo nativo do sing-box, executado em modo TUN,
intercepta o tráfego das aplicações e decide automaticamente qual VPN deve ser usada
com base no domínio ou no endereço IP de destino.

Na prática, o operador continua abrindo navegador, cliente SQL, IDE e outras
ferramentas normalmente. Não é necessário configurar proxy em cada aplicação nem
conectar e desconectar VPNs manualmente a cada troca de contexto.

> O escopo atual suporta OpenVPN, Fortinet SSL VPN, Azure P2S com Entra ID e
> Pangolin. O planejamento, a arquitetura e os
> experimentos vivem no repositório de documentação `vpnhub-doc`, ao lado deste:
> [`FUTURE_FEATURES.md`](../vpnhub-doc/FUTURE_FEATURES.md) para evoluções previstas,
> [`IMPLEMENTATION_PLAN.md`](../vpnhub-doc/IMPLEMENTATION_PLAN.md) para o estado da
> implementação e
> [`PYWEBVIEW_IMPLEMENTATION_PLAN.md`](../vpnhub-doc/PYWEBVIEW_IMPLEMENTATION_PLAN.md)
> para a arquitetura e a distribuição do aplicativo desktop, e
> [`TUNNEL_DRIVER_ARCHITECTURE.md`](../vpnhub-doc/TUNNEL_DRIVER_ARCHITECTURE.md) para
> o contrato de drivers.

## Por que este projeto nasceu

O projeto nasceu de um problema recorrente no atendimento simultâneo a diferentes
órgãos públicos e empresas. Cada cliente fornece sua própria VPN, seus servidores
DNS internos e suas redes privadas. Quando esses perfis são conectados diretamente
no computador do operador, eles podem:

- instalar uma rota padrão e capturar todo o tráfego da máquina;
- substituir os servidores DNS do sistema;
- criar rotas incompatíveis com outra VPN já conectada;
- usar as mesmas faixas privadas empregadas por outro cliente;
- exigir que o operador desconecte uma VPN antes de trabalhar em outra.

Esse modelo funciona para um cliente por vez, mas se torna improdutivo quando o
trabalho envolve várias redes ao longo do dia — ou quando é necessário consultar um
banco em um cliente enquanto uma aplicação de outro cliente permanece aberta.

A motivação do VPN Hub é transformar essas VPNs em caminhos independentes e
simultâneos. Cada túnel fica confinado ao seu próprio container, enquanto o host
recebe uma camada única de roteamento transparente.

## O que o projeto resolve

Com o VPN Hub é possível manter várias VPNs OpenVPN ativas e acessar, por cliente:

- aplicações HTTPS internas resolvidas pelo DNS corporativo;
- bancos Oracle, PostgreSQL e outros serviços TCP;
- servidores acessados diretamente por IP;
- domínios privados que não existem no DNS público.

O tráfego comum da internet continua usando a conexão direta do host. Somente os
domínios e CIDRs declarados para um cliente são enviados à VPN correspondente.

## Objetivos de projeto

- Manter múltiplas VPNs ativas simultaneamente.
- Isolar completamente os túneis e seus efeitos de rota e DNS.
- Oferecer acesso transparente para aplicações sem suporte a proxy.
- Evitar OpenVPN, certificados e credenciais instalados diretamente no host.
- Usar uma única fonte de configuração para gerar sing-box e Docker Compose.
- Detectar ambiguidades antes de alterar o ambiente em execução.
- Funcionar em macOS, Linux e Windows com o mesmo CLI em Python.
- Oferecer a mesma SPA no navegador local e em um aplicativo desktop pywebview.
- Manter segredos, perfis e artefatos gerados fora do Git.

## O que não faz parte do escopo atual

- FortiClient oficial como driver de container. O POC em `vpnhub-doc`
  (`pocs/forticlient-gui`) mapeou a API do daemon por inteiro e mesmo assim foi
  retirado: o processo de túnel
  trava em `Get DBUS session bus address` e cresce em memória sem limite, porque
  aquele build depende de uma sessão de desktop. Gateways Fortinet são atendidos
  pelo driver `fortinet`;
- perfis WireGuard genéricos; Pangolin é a exceção revisada, porque o CLI oficial
  é dono do transporte WireGuard e o mantém dentro do contrato isolado do driver;
- recuperação automática persistente de túneis;
- resolução automática de sobreposição por processo, usuário ou porta;
- instalação silenciosa de dependências ou elevação automática de privilégio.

## Visão geral da arquitetura

```text
aplicações no host
        │
        ▼
sing-box 1.13.14 (nativo, TUN, auto_route)
        │
        ├── domínio/CIDR do cliente A ──► SOCKS5 127.0.0.1:1081
        │                                    │
        │                                    ▼
        │                       agente + cliente VPN do cliente A
        │
        ├── domínio/CIDR do cliente B ──► SOCKS5 127.0.0.1:1082
        │                                    │
        │                                    ▼
        │                       agente + cliente VPN do cliente B
        │
        └── demais destinos ─────────────► conexão direta
```

### Por que o sing-box roda no host

A interface TUN precisa existir na mesma pilha de rede das aplicações que serão
interceptadas. Se o sing-box também estivesse em um container, ele enxergaria apenas
o tráfego daquele namespace de rede, e as aplicações do host deixariam de ter acesso
transparente.

Por isso, o sing-box é o único componente de rede executado nativamente. O OpenVPN
permanece isolado dentro dos containers.

### Por que existe um SOCKS5 por cliente

Cada container publica sua porta `1080/tcp` em uma porta diferente do loopback:

```text
local SOCKS port = 1080 + client index
```

Assim, o cliente de índice `1` usa `127.0.0.1:1081`, o de índice `2` usa
`127.0.0.1:1082` e assim por diante.

Isso elimina a necessidade de IP fixo para container, bridge compartilhada, NAT
entre clientes ou comunicação direta entre os túneis. As conexões SOCKS apontam
para `127.0.0.1`, que não retorna à interface TUN, evitando loop de roteamento.

### Como o DNS interno funciona

Para domínios de uma VPN sem override manual, o sing-box responde com FakeIP e
preserva a associação com o hostname. A conexão subsequente chega ao SOCKS5 com o
nome original, e o container a resolve usando os servidores DNS fornecidos pelo
perfil ou pelo gateway da própria VPN. Esses servidores alteram somente o
arquivo gerado montado em `/etc/resolv.conf` no container isolado; nunca o
resolvedor do host. O restante do filesystem continua somente leitura. O Pangolin
é a única exceção revisada: recebe também um volume nomeado, limitado ao estado de
autorização do CLI. O DNS público usa DNS-over-HTTPS pela conexão direta.

Quando uma rota captura um hostname público declarado como gateway ou endpoint de
autenticação, ele recebe regras exatas de bootstrap com `dns-public` e outbound
`direct`, posicionadas antes das regras de domínio das VPNs. Assim, um wildcard como
`*.department.example` continua enviando os sistemas internos ao túnel, mas não captura
`vpn.department.example` antes que o SSO tenha conseguido estabelecer a própria conexão.

O campo opcional `internal_dns` mantém um override explícito para gateways que não
anunciam DNS. Nesse caso, as consultas são enviadas por TCP ao endereço configurado,
através do mesmo outbound SOCKS5 usado pelo tráfego da aplicação.

Essa escolha evita depender de `SOCKS5 UDP ASSOCIATE` através de uma porta publicada
pelo Docker, um caminho mais frágil e variável entre runtimes.

### Isolamento dos containers

Cada cliente é gerado como um projeto Docker Compose independente, com sua própria
rede padrão. Projetos de clientes diferentes não compartilham bridge nem conhecem os
endereços uns dos outros. A única superfície publicada é o SOCKS5 em `127.0.0.1`.

Há **um** container por cliente: o agente dentro da imagem serve o próprio SOCKS5 e
programa o próprio kill switch. Não existe mais sidecar de proxy.

O kill switch não é opcional e não é uma capacidade que um driver possa declinar. A
regra vale para todos:

> O endpoint SOCKS5 não pode transportar tráfego enquanto o túnel não está
> estabelecido.

Dois mecanismos garantem isso, e o agente usa os dois porque falham de formas
diferentes: uma política `default-deny` instalada **antes** de o proxy existir, que
continua valendo mesmo se o próprio processo do driver travar, e o fechamento do
endpoint no instante em que o estado do túnel muda, que também derruba as conexões
já estabelecidas — algo que só o firewall deixaria penduradas.

## Drivers de túnel

O que a camada de roteamento enxerga é sempre a mesma coisa: um endpoint SOCKS5 em
loopback. Qual cliente VPN produz esse endpoint é escolha por conexão, feita através
do contrato versionado descrito em
[`TUNNEL_DRIVER_ARCHITECTURE.md`](../vpnhub-doc/TUNNEL_DRIVER_ARCHITECTURE.md).

| Driver | Cliente | Autenticação | Configuração |
| --- | --- | --- | --- |
| `openvpn` | OpenVPN 2, pela management interface do próprio cliente | password, certificate, otp | perfil `.ovpn` importado |
| `fortinet` | `openfortivpn` 1.23.1 compilado do fonte | password, otp, saml | campos do gateway |
| `pangolin` | Pangolin CLI 0.15.1 oficial e verificado por SHA-256 | device | URL HTTPS do servidor |
| `azure` | OpenVPN 2.7.6 com o buffer do canal de controle corrigido | oidc | `azurevpnconfig.xml` importado |

Dois drivers anteriores foram removidos em vez de mantidos funcionando:
`gluetun-openvpn`, com seu sidecar de proxy, e `openvpn3`, que rodava o OpenVPN 3
Linux. O segundo é uma decisão de arquitetura e vale registrar o motivo: o OpenVPN 3
Linux é um cliente de desktop, cujos serviços D-Bus esperam um system bus, um
`org.freedesktop.hostname1` ativável, um resolver registrado e um helper setuid.
Rodá-lo aqui exigia devolver `SETPCAP`, `SETUID`, `SETGID`, `DAC_OVERRIDE`,
`DAC_READ_SEARCH` e `SYS_PTRACE`, e desligar o `no-new-privileges` — quase tudo o que
o template de segurança existe para impedir — e ainda assim o túnel não subia. O
OpenVPN 2 é um binário só, que abre `/dev/net/tun` e configura a interface. Sua
imagem recebe apenas `NET_ADMIN` para o túnel e `NET_RAW` para os comandos de
diagnóstico ICMP incluídos nas imagens.

Nenhum dos dois nomes resolve para coisa alguma: uma configuração que nomeia um
cliente que este build não executa deve dizer isso, em vez de subir outro no lugar.
Uma entrada antiga com `"driver": "openvpn3"` passa a ser `"driver": "openvpn"`, com
o mesmo perfil `.ovpn`.

### Imagens são construídas localmente ou entregues dentro do aplicativo

Nenhuma imagem de driver é publicada. Cada uma é construída na máquina que vai
executá-la:

```bash
python3 vpn.py drivers list
python3 vpn.py drivers build openvpn
python3 vpn.py drivers build pangolin
```

Uma distribuição desktop leva archives pré-compilados dos quatro drivers dentro do
próprio pacote: `linux/amd64` no Windows e Linux e `linux/arm64` no macOS Apple
Silicon. Esses archives transitam como artefatos privados do workflow, nunca por um
registry. Durante uma ação explícita de criação ou início, o aplicativo verifica
tipo, tamanho, plataforma e SHA-256 antes do `image load`, e depois confere o image ID
carregado. Uma falha não autoriza `pull`, build silencioso nem confiança apenas na
tag. No checkout, o fluxo `local_build` abaixo continua disponível.

Não há nada a preencher antes. O build funciona como está, e o
`drivers/images/<imagem>/digests.lock` serve para duas coisas diferentes:

- `local_build` é escrito sozinho depois de cada build. É por ele que o host sabe se
  a imagem existe nesta máquina, para mostrar "indisponível, construa com X" em vez
  de falhar na hora de subir a conexão.
- `build_args` são **sobrescritas opcionais**, vazias por padrão. Vazio significa
  seguir o que o Dockerfile define, que para uma imagem reconstruída na própria
  máquina costuma ser o que você quer: um rebuild pega as correções de segurança em
  vez de congelar uma base que já não as tem. Preencha só quando precisar reproduzir
  um build exato — e vale saber que fixar um hash congela, mas não prova
  autenticidade de quem baixou primeiro.

### Autenticação interativa

Um login interativo é uma operação longa com uma pausa no meio, que é exatamente o
que o modelo de operações já expressa. Quando o driver pede credenciais, o desafio
viaja no próprio registro da operação e a interface, que já faz polling nele,
renderiza a ação.

O host responde o que puder sozinho: se a conexão usa senha e há credenciais
guardadas no cofre do usuário do sistema operacional, ninguém é perguntado. OTP,
SAML, OIDC e autorização de dispositivo pausam de verdade, porque só o operador
consegue produzi-los.

O armazenamento usa Keychain no macOS, Credential Manager da conta atual com
persistência limitada à máquina local no Windows e Secret Service da sessão gráfica
no Linux. Não existe fallback em arquivo, variável de ambiente ou backend alternativo.
Este é um corte limpo: arquivos `.env` de versões de desenvolvimento anteriores não
são lidos, migrados nem removidos.

No driver Fortinet, o usuário segue por um descritor anônimo herdado e senha/OTP
seguem pela interface `pinentry` do `openfortivpn`, ligada a um socket Unix `0600`
dentro do container. Nenhum desses valores entra em argumentos, ambiente ou arquivo
persistente; o `driver_config` continua contendo apenas dados não secretos do
gateway.

O mesmo driver usa o laço documentado `--persistent=<interval>` do openfortivpn
para recuperar perdas transitórias do transporte sem encerrar imediatamente o
container. O intervalo padrão é 5 segundos e pode ser ajustado entre 0 (desativado)
e 60 segundos no assistente ou no botão **Edit** da conexão. Durante a reconexão, o
SOCKS permanece fechado e o agente continua impondo seu prazo máximo de recuperação.

Azure ponto-a-site com Entra ID segue o mesmo desenho, e sem código da Microsoft: o
cliente Linux deles é descontinuado em 31/08/2026, enquanto o protocolo do gateway é
OpenVPN comum com o token de acesso no lugar da senha. O driver renova o token pelo
refresh token e responde cada renegociação do OpenVPN pela interface de management,
que é o que mantém o túnel de pé sem ninguém olhando. Se o Entra ID não for
obrigatório, mudar o gateway para autenticação por certificado dispensa driver novo.

Pangolin usa o fluxo de autorização de dispositivo do CLI oficial. A conexão pede
somente a origem HTTPS, como `https://pangolin.company.example`; a UI recebe o link
com o código público e o login termina no navegador, sem listener de callback. O
container recebe o mesmo hostname estável do container, como `vpnhub-customer-a`;
a sessão e as credenciais Olm ficam em um volume nomeado
`vpnhub-pangolin-3-state`, com diretório
raiz `0700`. Reiniciar, recriar ou renomear a conexão preserva a autorização; excluir
a VPN pela aplicação remove também o volume. Uma sessão ausente, revogada ou emitida
por outra origem volta de forma segura ao login de dispositivo. Em seguida o driver
executa `pangolin up --attach`: o modo anexado é obrigatório porque o modo
destacado replica `id` e `secret` em argumentos de outro processo e o deixa fora da
supervisão direta. O hole punching padrão do CLI permanece habilitado para alcançar
instalações sem relay utilizável. Depois da autorização, o driver usa a mesma troca
autenticada de token do Olm para obter e resolver os `exitNodes` do servidor; o kill
switch libera somente esses transportes UDP antes de iniciar o túnel. Depois do
registro, esses exit nodes permanecem liberados para a coordenação e os endpoints
UDP de peers descobertos na API Unix local do Olm são acrescentados e sincronizados
no kill switch. O driver só considera o túnel saudável quando ao menos um peer
reportado está conectado. O tráfego das aplicações continua
saindo exclusivamente pela interface `pangolin` e pelo SOCKS5 do agente.

Para gateways SAML da Fortinet, o navegador é o seu, na sua máquina. A interface
oferece o link e nunca abre um navegador sozinha; o gateway redireciona de volta para
`127.0.0.1:<sso_port>`, que a porta publicada do container entrega ao cliente VPN.
VPN Hub usa `8020` por padrão; se o gateway anunciar outra porta, ela deve ser
configurada. Dois logins simultâneos ainda podem colidir nela — o host serializa os
logins interativos por isso.

O bridge tolera o pequeno intervalo entre a publicação da porta e a abertura do
listener do cliente. Depois que o callback de uso único é entregue, requisições
auxiliares do navegador são descartadas silenciosamente. O retorno de sucesso usa a
mesma página para Fortinet e Azure e tenta fechar a aba automaticamente após três
segundos. Se o certificado do gateway não estiver na CA pública da imagem e ainda
não existir um pin, o cliente aceita somente a primeira impressão digital SHA-256
observada na execução atual e a publica para o host persistir. O cookie SAML permanece
em memória no mesmo processo, portanto o usuário não precisa repetir o login. Esse
TOFU (*trust on first use*) não desabilita a validação: nas conexões seguintes, um
certificado diferente nunca substitui o pin em silêncio e exige confirmação explícita
na UI. Falhas determinísticas encerram o container sem acionar
`restart: on-failure`.

Os logins de navegador do Azure, Fortinet e Pangolin têm uma janela comum de três
minutos. Depois que uma tentativa apresenta qualquer desafio interativo, uma falha
que encerre o processo permanece parada e visível para diagnóstico: o
`restart: on-failure` não abre outro login automaticamente, pois a sessão autorizada
vivia apenas no processo e no tmpfs. No Fortinet, o laço persistente pode recuperar
uma perda transitória sem encerrar esse processo; depois que ele termina, uma nova
tentativa começa somente por uma ação explícita **Start**.
No Fortinet, a imagem aplica um patch versionado ao listener SAML do `openfortivpn`
para mantê-lo aberto pelo mesmo prazo mostrado na interface. Se nenhum callback
válido chegar, a tentativa termina como `auth_timeout` e permanece parada até uma
nova ação do operador. O log registra se o gateway aceitou ou recusou o callback,
sem registrar o identificador da sessão.

O método e a porta são configurados no botão **Edit** do card, com a conexão parada.
Ao escolher **Single sign-on in your browser** no Fortinet, `sso_port` usa `8020` por
padrão e só precisa ser alterado se o gateway anunciar outro valor. O mesmo diálogo
permite renomear qualquer conexão, trocar seu método entre os declarados pelo driver
e manter, substituir ou remover as credenciais protegidas. O índice e a porta SOCKS
são preservados; o driver não é editável porque determina o formato do perfil e a
imagem. Fechar o diálogo
de autenticação cancela a tentativa em vez de deixar o container aguardando, e uma
operação pendente bloqueia apenas as ações do próprio card. O botão **Stop** desse
card continua disponível como saída de emergência enquanto início, autenticação ou
teste aguardam conclusão.

Pela linha de comando, a resposta vem sempre do stdin, nunca de um argumento:

```bash
echo '{"otp": "123456"}' | python3 vpn.py auth submit cliente <challenge-id>
python3 vpn.py auth cancel cliente <challenge-id>
```

### O lado do host

`GET /api/v1/host-tun-provider` e `python3 vpn.py host-tun` expõem quem cria a
interface TUN no namespace das aplicações do host. Ele declara duas coisas que mudam
o que o produto garante: se intercepta mesmo as aplicações do host e se gerencia o
resolvedor do sistema. No macOS as duas são verdadeiras; onde a segunda não for, a
interface avisa que nomes que só resolvem dentro do túnel não vão resolver, em vez de
deixá-los falhar em silêncio.

## Fluxo de uma conexão

Quando uma aplicação tenta acessar `db.internal.acme.example`:

1. o sing-box intercepta a consulta DNS pelo TUN;
2. a regra de domínio identifica que o nome pertence ao cliente `acme`;
3. o servidor FakeIP devolve um endereço sintético associado ao nome original;
4. a conexão TCP para esse endereço é novamente interceptada pelo sing-box;
5. o tráfego é enviado ao SOCKS5 `127.0.0.1:1081` com o hostname original;
6. o container resolve o nome usando o DNS anunciado pela VPN;
7. o agente abre a conexão na própria pilha de rede;
8. o cliente VPN daquele driver a encaminha pelo túnel.

Para a aplicação, todo esse processo é transparente.

## Versões fixadas

- sing-box `1.13.14`;
- Python 3.10 ou superior, usando apenas a biblioteca padrão;
- as versões dos clientes VPN, que ficam em cada imagem de driver e são construídas
  localmente — veja `drivers/images/<imagem>/`.

O projeto fixa versões em vez de usar `latest`. O sing-box remove e substitui campos
de configuração entre séries, portanto aceitar uma atualização automaticamente
poderia invalidar os arquivos gerados. A versão `1.13.14` foi reconfirmada como a
release estável adotada pelo projeto em 18 de agosto de 2026. Consulte a
[release 1.13.14](https://github.com/SagerNet/sing-box/releases/tag/v1.13.14), o
[guia de migração](https://sing-box.sagernet.org/migration/) e a
[validação de configuração](https://sing-box.sagernet.org/configuration/).

Uma atualização deve alterar configuração, templates, documentação e testes no
mesmo conjunto de mudanças. Releases alpha, beta ou RC não devem ser adotadas
automaticamente.

## Estrutura do repositório

```text
vpnhub/
├── AGENTS.md
├── README.md
├── clients.example.json         # safe, versioned configuration template
├── clients.json                 # local source of truth, ignored by Git
├── vpn.py                       # cross-platform operator CLI
├── drivers/
  contract/           # contrato tipado, sem dependências, compartilhado
  agent/              # supervisor, kill switch e SOCKS5 dentro do container
  plugins/            # um cliente VPN por plugin
  images/             # um Dockerfile e seus pins por imagem
templates/
│   ├── driver-compose.yaml.tmpl
│   └── sing-box.json.tmpl
├── clients/
│   ├── README.md
│   └── acme/
│       ├── acme.ovpn            # local and ignored
│       ├── ca.crt               # local and ignored
│       └── client.key           # local, sensitive and ignored
├── tests/
│   └── test_vpn.py
└── generated/                   # generated and ignored
    ├── manifest.json
    ├── sing-box/config.json
    └── clients/acme/
        ├── compose.yaml
        └── config/
```

## Segurança dos arquivos locais

Cada perfil deve ficar em `clients/<name>/`, ao lado dos arquivos auxiliares
referenciados pelo OpenVPN.

```text
clients/
└── acme/
    ├── acme.ovpn
    ├── ca.crt
    └── client.key
```

Um `.ovpn` pode conter certificados, chaves privadas e outros dados sensíveis em
blocos inline. Por isso, o diretório completo de cada cliente é tratado como local e
ignorado pelo Git, assim como `clients.json` e `generated/`.

Quando a VPN exige usuário e senha, a interface grava o par como um único item no
cofre de credenciais do usuário. `clients.json` contém somente uma referência opaca
`credential_ref`; usuário e senha não são gravados no AppData nem em arquivos do
projeto. A aplicação nunca exibe ou preenche novamente os valores armazenados.

Nunca use `git add -f` para incluir perfis, credenciais, chaves ou artefatos gerados.

## Pré-requisitos

- Docker com Compose v2, containers Linux, `NET_ADMIN`, `NET_RAW` e `/dev/net/tun`;
- Python 3.10 ou superior;
- nas interfaces browser e desktop, a dependência `credentials` e o cofre nativo da
  sessão do usuário são obrigatórios; no Linux, isso significa um Secret Service
  funcional na sessão D-Bus;
- sing-box na versão exata configurada, instalado pelo bootstrap no armazenamento
  local do projeto;
- no macOS, Apple Command Line Tools para fornecer o Python de sistema protegido
  usado pelo helper privilegiado, sem executar o `.venv` como root.

Para usar o CLI sem a interface e ainda responder automaticamente aos desafios de
senha, instale `.[credentials]`. Os extras `browser` e `desktop` já incluem exatamente
o mesmo conjunto fixado. Sem ele, os demais comandos do CLI continuam disponíveis e
`up` orienta o uso transitório de `auth submit`.

O ciclo de vida nativo varia conforme a plataforma:

- macOS: o setup explícito instala o helper restrito `io.vpnhub.helper` como
  LaunchDaemon após a confirmação administrativa do sistema; o helper executa
  somente o sing-box e as operações de roteamento permitidas;
- Linux: o VPN Hub reconhece uma unit previamente provisionada chamada
  `vpnhub-sing-box.service`;
- Windows: o VPN Hub reconhece um serviço previamente provisionado chamado
  `VPNHubSingBox`, que deverá usar um wrapper adequado.

O projeto não instala Docker, Podman ou OrbStack. O `bootstrap.py` pode instalar
somente a versão fixada do binário sing-box no armazenamento local do projeto,
mediante comando e confirmação explícitos. A instalação do binário continua
separada do helper e do apply/reload. No macOS, a instalação do helper exige uma
aprovação administrativa explícita porque a implementação TUN da linha de comando
precisa criar e configurar uma interface `utunN` privilegiada.

A API e a interface web não são executadas como root e nunca recebem nem armazenam
a senha administrativa. O prompt é apresentado pelo próprio macOS; depois da
aprovação, o helper aceita somente `status`, aplicação de configuração validada,
parada e leitura limitada de logs por um socket Unix restrito ao usuário instalador.

## Interfaces web e desktop

A interface Svelte é um requisito central do projeto. Ela roda sem login, mas fica
restrita ao loopback e aplica validação de `Host`, `Origin`/`Referer` e nonce CSRF em
toda mutação. O build estático e a API FastAPI são servidos na mesma origem; nenhuma
dependência visual é carregada da internet em produção.

Funcionalidades disponíveis nesta fase:

- área de trabalho compacta inspirada em aplicativos desktop, com abas de conexões
  e troubleshooting, indicador de itens que exigem atenção e estado vazio que não
  força rolagem quando ainda não há conexões;
- menu global ao lado de **Add connection**, com informações da versão, verificação
  de atualizações reservada para uma versão futura e configurações persistentes para
  exibir o ícone no tray — habilitado por padrão — e iniciar no login do sistema;
- iconografia consistente com o pacote oficial `@lucide/svelte`, carregado localmente,
  com imports tree-shakable e avisos ISC/MIT incluídos na distribuição desktop;
- diagnóstico de pré-requisitos com Docker, OrbStack e Podman;
- instalação assíncrona e explícita da versão fixada do sing-box no armazenamento
  local, com verificação de checksum, versão e configuração;
- painel unificado **Host routing service**, com estado do binário, serviço nativo,
  configuração gerenciada, estados **Not configured**, **Stopped**, **Running** e
  **Failed**, além da próxima ação necessária; o runtime Python protegido do helper
  do macOS só recebe um card próprio quando não está disponível;
- leitor dos logs locais do serviço sing-box, com stdout, stderr, último erro fatal,
  atualização manual e limite de linhas;
- setup explícito do serviço de roteamento, separado da aplicação de rotas; no
  macOS, a interface explica por que a TUN exige privilégio, que será instalado um
  helper restrito e que a API continuará sem privilégio;
- assistente para importar um perfil OpenVPN, arquivos externos referenciados e
  credenciais opcionais; a extensão é validada antes do review, e uma falha anterior
  ao salvamento permite voltar sem perder os campos preenchidos;
- armazenamento local do perfil com permissões restritas e credenciais duráveis no
  cofre nativo do sistema operacional;
- criação assíncrona com progresso conciso, início do container e teste de health;
- resolução do domínio do endpoint OpenVPN antes de cada início ou reinício;
- dashboard com polling visível a cada dez segundos, status, uptimes, health,
  reinícios e último erro; o processo da bandeja continua monitorando transições em
  segundo plano e notifica conexão, queda, reconexão e nova autenticação, sempre com
  o nome da conexão e o driver; quando o runtime de containers muda de estado, o
  mesmo polling atualiza os checks da aba Troubleshooting sem recarregar a página;
- leitor local das últimas 500 linhas por serviço do projeto Compose, reunindo
  `tunnel` e `socks`, com atualização manual;
- start, stop, restart, exclusão somente do container e remoção completa da VPN com
  confirmação digitada; enquanto uma ação está sendo enviada ou executada, as demais
  ações de conexão ficam bloqueadas;
- painel **Debug** disponível somente para containers em execução, com terminal
  xterm.js ligado a um PTY/ConPTY real, ping, traceroute e curl verboso; o terminal
  ocupa a área útil do diálogo, suporta sinais como `Ctrl+C`, redimensionamento,
  seleção de texto, histórico e autocompletar, e preserva a sessão ao fechar e
  reabrir o painel na mesma execução da UI; o curl sempre mostra os headers
  recebidos, suas respostas textuais são limitadas a 1.000 caracteres na tela e
  respostas binárias podem ser baixadas;
- edição de qualquer conexão parada, incluindo renomeação, método de autenticação,
  manutenção, substituição ou remoção de credenciais e campos declarados pelo
  driver; a porta de callback SAML do Fortinet usa `8020` por padrão;
- cadastro com normalização e validação imediatas na própria UI, edição atômica,
  transferência e remoção de rotas por domínio, IP ou CIDR, com nome DNS local
  opcional para destinos IP; o backend repete a validação no salvamento;
- gerenciamento das rotas de cada VPN em uma tabela dedicada, com ações explícitas
  de adição, edição e remoção;
- indicação explícita do cliente proprietário quando existe conflito.
- estado visível de rotas pendentes e aplicação explícita com geração, validação,
  instalação, reload, verificação de TUN/API local e rollback em caso de falha; a
  ação permanece visível, porém desabilitada com orientação quando o serviço
  sing-box não está ativo; antes do reload, a aplicação registra e para pelo nome
  exato os containers ativos, incluindo imagens antigas ou modificadas localmente,
  e depois recria exatamente esse conjunto pelo fluxo normal de autenticação,
  renovando os bind mounts dos artefatos gerados, inclusive quando precisa restaurar
  a configuração anterior após uma falha;
- diagnóstico de portas capaz de reconhecer bindings SOCKS5 publicados pelos
  próprios projetos Compose do VPN Hub, sem tratá-los como conflitos externos.

O importador recebe um único `.ovpn` e até 32 arquivos auxiliares referenciados por
nome relativo, como CA, certificado e chave. O bundle completo é limitado a 10 MiB,
usa nomes de arquivo seguros e permanece somente no armazenamento local ignorado
pelo Git. A aplicação no serviço nativo é uma ação separada. No macOS ela registra
um LaunchDaemon restrito após a aprovação administrativa exibida pelo próprio
sistema; Linux e Windows podem exigir provisionamento privilegiado externo. Se a
ativação falhar, o cadastro local permanece pendente e a última configuração
instalada é restaurada.

### Aplicativo desktop

O shell pywebview usa a mesma SPA e a mesma fachada Python do modo browser, mas troca
o transporte HTTP por uma ponte tipada com allowlist fechada. O processo GUI não
importa FastAPI ou Uvicorn e não oferece `/api` nem terminal por uma porta de rede. O
servidor interno que o pywebview pode criar em loopback entrega somente os assets
estáticos do frontend.

Os quatro launchers Python deixam cada modo explícito:

```bash
python3 scripts/run-browser.py          # build estático + API em 127.0.0.1:8844
python3 scripts/run-browser-dev.py      # FastAPI reload + Vite/HMR
python3 scripts/run-desktop.py          # build estático + bridge pywebview
python3 scripts/run-desktop-dev.py      # pywebview + Vite/HMR + restart Python
```

A abertura manual mostra a janela e, por padrão, inicia o tray. As duas preferências
podem ser alteradas em **Settings**; o estado fica em `data/preferences.json`, enquanto
o autostart continua delegado ao mecanismo de login de cada sistema e é criado ou
removido no momento em que a preferência é salva. A intenção de iniciar no login é
persistida separadamente; em cada startup, uma entrada gerenciada ausente ou
desatualizada é recriada, sem substituir arquivos externos. O autostart usa o mesmo
executável com `--tray-only`; no checkout, ele consome o último build estático
concluído e nunca executa npm ou inicia Vite/HMR. O launcher explícito
`scripts/run-desktop.py` atualiza esse build antes de abrir a GUI, enquanto
`scripts/run-desktop-dev.py` mantém o HMR restrito à sessão de desenvolvimento.
Abrir pelo tray mostra e focaliza a janela. Desabilitar
o autostart no macOS descarrega o LaunchAgent da sessão atual; seus diagnósticos ficam
em `~/Library/Logs/VPN Hub/tray.log`, fora de diretórios protegidos pelo TCC.
Desabilitar o tray o remove da sessão atual; habilitá-lo o inicia sem reiniciar o
aplicativo. Com
o tray habilitado, fechar a janela apenas a esconde; sem ele, a janela fecha
normalmente.
**Quit** encerra a apresentação, monitores e terminais próprios, mas não para
containers nem sing-box. **Stop all connections and quit** para os containers configurados,
confirma que nenhum continua em execução e somente então desativa o sing-box/TUN e
suas rotas. No macOS, fechar a janela ou usar `Command+W` mantém somente
o tray visível e remove o aplicativo do Dock; abrir a janela pelo tray restaura o
ícone do Dock. Um Quit explícito pelo Dock, pelo menu da aplicação ou com `Command+Q`
encerra também o tray, seguindo a convenção nativa sem alterar o estado da rede.

No startup desktop, um provedor de roteamento já instalado e compatível, com uma
configuração instalada disponível, é ativado sem nova autorização administrativa.
Se nenhum container configurado estiver rodando, a aplicação primeiro desativa o
provedor para remover o TUN e as rotas anteriores e só depois inicia o sing-box. Se
houver container rodando, essa limpeza não ocorre. Um helper ausente, quebrado ou
desatualizado nunca é instalado ou reparado silenciosamente por esse fluxo.

Nos cards, **Restart** só fica disponível quando o processo do container está em
execução. **Manage routes** permanece como ação direta; logs e ferramentas de debug
ficam no menu da conexão. Remover uma conexão recalcula imediatamente os checks de
Troubleshooting e, quando a configuração instalada ainda contém as rotas removidas,
a ação para aplicar a alteração continua visível mesmo após a última conexão sair.

No checkout e nos launchers de desenvolvimento, a saída do aplicativo desktop
permanece no console. Na distribuição empacotada, stdout, stderr e stack traces são
gravados em arquivos diários privados `data/logs/application-AAAA-MM-DD.log` dentro
do AppData da plataforma. Somente os três dias mais recentes são mantidos. Antes da
gravação, senhas, passphrases, códigos temporários, tokens, cookies, credenciais em
URLs e material de chaves privadas são substituídos por marcadores de redação. Eventos
rotineiros de status não são usados como fallback de log quando uma notificação do
sistema não está disponível.

O aplicativo e o tray usam os assets revisados em `packaging/icons`. O tray escolhe
o desenho monocromático branco ou escuro conforme a aparência do sistema no início
da sessão. A GUI informa ao backend nativo o formato apropriado para cada plataforma:
`.icns` no macOS, `.ico` no Windows e `.png` no Linux. Isso também substitui o ícone
do Python no Dock durante o desenvolvimento desktop no macOS; a listagem de processos
continua identificando o interpretador Python porque o modo de desenvolvimento não é
um bundle. Na distribuição empacotada, o executável e a aplicação se chamam
**VPN Hub**. O Windows ainda exibe subprocessos `msedgewebview2.exe` do WebView2 e o
Linux pode depender da integração do ambiente desktop para agrupar e nomear a janela.

No checkout, recursos e dados continuam na raiz do projeto. No aplicativo empacotado,
SPA, templates, schemas, helper e imagens são recursos somente leitura, enquanto os
dados mutáveis ficam nestes diretórios:

| Plataforma | Dados do aplicativo |
| --- | --- |
| Windows | `%LOCALAPPDATA%\VPN Hub` |
| Linux | `$XDG_DATA_HOME/vpnhub` ou `~/.local/share/vpnhub` |
| macOS | `~/Library/Application Support/VPN Hub` |

Na primeira execução, `clients.example.json` é copiado atomicamente para
`clients.json` sem sobrescrever configuração existente. Desinstalar o aplicativo não
remove automaticamente esse diretório; preserve-o para upgrade ou apague-o
explicitamente depois de revisar os perfis e dados locais.

## Início rápido

O guia [QUICK_START.md](QUICK_START.md) contém a preparação completa para macOS,
Linux e Windows, a construção local das imagens de driver, os modos de browser e os
modos desktop:

- modo integrado, com FastAPI servindo API e build Svelte em
  `http://127.0.0.1:8844/`;
- desenvolvimento local, com reload do FastAPI e Vite/HMR em
  `http://127.0.0.1:5173/`;
- GUI local, com pywebview e bridge Python sem API de rede;
- GUI de desenvolvimento, com Vite/HMR e restart coordenado do processo Python.

### Preparação do ambiente

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -e '.[browser,desktop,dev]'
npm --prefix web ci
npm --prefix web run build
```

O diagnóstico padrão é somente leitura:

```bash
python3 bootstrap.py check
python3 bootstrap.py check --json
```

Para instalar apenas o binário sing-box fixado no diretório local ignorado pelo
Git, com validação de tamanho, SHA-256 publicado, versão e configuração:

```bash
python3 bootstrap.py install-sing-box --yes
```

No macOS, o helper pode ser instalado separadamente, sem ativar rotas:

```bash
python3 bootstrap.py install-routing-helper
```

A alternativa recomendada é usar **Set up routing service** na UI, que
explica o motivo da autorização e executa instalação e primeira ativação como uma
única operação explícita.

### Executar a interface no browser ou no desktop

O build Svelte é gravado em `web/build/`, que continua ignorado pelo Git. O servidor
integrado serve exatamente esse diretório e recusa a inicialização quando
`web/build/index.html` não existe. Para compilar e iniciar o tray junto com o servidor
loopback:

```bash
./scripts/build-web.sh
./scripts/start-vpnhub.sh
```

O launcher Python equivalente e portátil é:

```bash
python3 scripts/run-browser.py --open-browser
```

No macOS, o launcher se desacopla do Terminal, grava a saída em
`data/logs/tray.log` e mantém somente o ícone da barra de menus, sem ícone no Dock.
Para diagnóstico em primeiro plano, use `./scripts/start-vpnhub.sh --foreground`.

O tray usa a mesma apresentação visual do desktop pywebview: oferece **Open VPN Hub**,
início automático no login da sessão gráfica, **Quit** e **Stop all containers and
quit**. O controlador visual comum não conhece pywebview, FastAPI nem Uvicorn; dois
adaptadores separados conectam suas ações ao ciclo de vida do desktop ou ao launcher
HTTP legado. **Quit** encerra somente o tray e o servidor Python. **Stop all containers
and quit** para todos os containers, desativa o sing-box/TUN e suas rotas e só então
encerra o processo. Se a limpeza falhar, o tray permanece aberto para mostrar o
erro. No macOS, depois da primeira aplicação de rotas, o helper privilegiado mantém
o sing-box habilitado e o relança após o boot. O diálogo da falha permite tentar a
limpeza novamente ou forçar a saída, deixando explícito que containers ou rotas
podem continuar ativos;
a desativação normal durante a saída desabilita o relançamento até uma nova aplicação
de rotas.

Para executar sem tray, use `.venv/bin/vpnhub-web --port 8844`. Ambos os launchers
servem `http://127.0.0.1:8844/` e não oferecem opção para escutar na LAN.

Para a GUI sem API HTTP, use:

```bash
python3 scripts/run-desktop.py
```

Durante o desenvolvimento browser, um único launcher coordena FastAPI e Vite:

```bash
python3 scripts/run-browser-dev.py
```

Para o desenvolvimento desktop, o Vite não recebe proxy `/api`; a SPA fala somente
com a bridge, e alterações Python reiniciam o processo gráfico coordenadamente:

```bash
python3 scripts/run-desktop-dev.py
```

Também é possível executar o desenvolvimento browser manualmente em dois terminais:

```bash
# Terminal 1: API com reload ao alterar arquivos Python
.venv/bin/uvicorn vpnhub.api:create_app --factory --host 127.0.0.1 --port 8844 --reload

# Terminal 2: Svelte com watcher e hot module replacement
npm --prefix web run dev
```

Nesse modo, abra `http://127.0.0.1:5173/`: a página estática em `8844` não recebe
HMR. O Vite encaminha HTTP e WebSocket de `/api` para a porta `8844`. Após alterar
`web/vite.config.ts`, reinicie o Vite; após um restart do backend, atualize a página
para receber o novo token CSRF mantido em memória. `npm test`, `npm run check` e
`npm run build` executam uma vez e encerram; apenas `npm run dev` permanece ativo
como watcher do frontend.

### Construir uma distribuição desktop

O build desktop usa uma única entrada Python, detecta o host nativo e recusa
cross-build. Instale o grupo de empacotamento e mantenha o runtime de containers em
execução para exportar as quatro imagens:

```bash
.venv/bin/python -m pip install -e '.[desktop,packaging]'
npm --prefix web ci
.venv/bin/python scripts/build-desktop.py \
  --version 0.1.0 \
  --output-dir dist/desktop \
  --unsigned
```

Os alvos aceitos são Windows x86_64 em ZIP, Ubuntu 22.04 x86_64 em TAR.GZ e macOS
14 arm64 em ZIP com `VPN Hub.app`. O build do macOS arm64 usa somente imagens
`linux/arm64`; ele não tenta produzir pacotes Windows ou Linux. No Windows, o
WebView2 Evergreen é um pré-requisito do sistema. No Linux, GTK 3, WebKitGTK 4.1 e
Ayatana AppIndicator precisam ser fornecidos pela distribuição.

Exit code zero só é retornado depois do diagnóstico executado de dentro do bundle e
da verificação do artifact. O diretório de saída recebe também `SHA256SUMS`, SBOM,
notices e build manifest com target, inventário e SHA-256. Uma release pública omite
`--unsigned` e exige as credenciais de assinatura configuradas no environment
protegido; macOS também exige notarização e staple antes da publicação.

## Configuração

O arquivo local `clients.json` é a única fonte editável de configuração e está
ignorado pelo Git. No primeiro uso do bootstrap, da API ou do CLI, ele é criado com
permissão `0600` a partir do template seguro e versionado
[`clients.example.json`](clients.example.json). Um arquivo local existente nunca é
sobrescrito por essa inicialização. JSON foi escolhido para que o CLI possa usar
somente a biblioteca padrão do Python, sem introduzir uma dependência de YAML.

```json
{
  "sing_box": {
    "version": "1.13.14",
    "tun_address": "172.19.0.1/30",
    "tun_mtu": 1500,
    "public_dns": "https://1.1.1.1/dns-query",
    "clash_api": "127.0.0.1:9090",
    "block_quic": true
  },
  "clients": [
    {
      "name": "acme",
      "index": 1,
      "driver": "openvpn",
      "config": "acme.ovpn",
      "routes": [
        {"type": "domain", "value": "*.internal.acme.example"},
        {"type": "network", "value": "10.20.0.0/24"}
      ],
      "test_hosts": ["api.internal.acme.example"],
      "databases": [
        {
          "name": "postgres-main",
          "type": "postgres",
          "host": "db.internal.acme.example",
          "port": 5432
        },
        {
          "name": "legacy-service",
          "type": "tcp",
          "host": "10.20.0.80",
          "port": 8443
        }
      ]
    }
  ]
}
```

### Campos globais

| Campo | Finalidade |
|---|---|
| `sing_box.version` | Versão exata suportada por este repositório. |
| `sing_box.tun_address` | Endereço e prefixo da interface TUN; não pode colidir com uma interface local. No macOS, o sistema escolhe dinamicamente um dispositivo `utunN`; no Linux, o nome estável é `vpnhub0`. |
| `sing_box.tun_mtu` | MTU entre 576 e 9000. Comece com 1500 e reduza somente se o caminho da VPN exigir. |
| `sing_box.public_dns` | Endpoint DNS-over-HTTPS usado fora dos domínios dos clientes. |
| `sing_box.clash_api` | Endereço loopback do controller usado para inspeção local. |
| `sing_box.block_quic` | Bloqueia UDP/443 para que navegadores retornem ao TCP, suportado pelo caminho SOCKS. |
| `sing_box.install_path` | Caminho absoluto opcional para sobrescrever o destino local gerenciado da configuração. |

Por padrão, todas as plataformas usam
`data/runtime/sing-box/config.json`, dentro do projeto e fora do Git. O caminho
pode ser sobrescrito explicitamente, mas isso normalmente deixa de ser necessário.

### Campos de cada cliente

| Campo | Finalidade |
|---|---|
| `name` | Identificador em letras minúsculas usado em caminhos, tags, projetos e containers. |
| `index` | Inteiro positivo e único. A porta SOCKS local é `1080 + index`. |
| `driver` | Driver do túnel. A lista vem do registro em `vpnhub/drivers.py`. |
| `authentication` | Método usado por esta conexão: `password`, `certificate`, `otp`, `saml`, `oidc` ou `device`. Precisa estar entre os que o driver declara. |
| `config` | Caminho seguro para o perfil, relativo a `clients/<name>/`. Só para drivers que importam perfil; a extensão exigida vem do driver. |
| `driver_config` | Campos tipados do driver, como `gateway`, `port`, `realm`, `trusted_cert`, `sso_port` e `persistent_interval` no Fortinet, ou `endpoint` no Pangolin. Segredos nunca ficam aqui. |
| `routes` | Lista ordenada de rotas. Cada item persiste explicitamente `type` (`domain`, `ip` ou `network`), `value` e, para IP, o `alias` opcional. Os campos antigos `domains`, `subnets` e `aliases` não são aceitos. |
| `internal_dns` | Override opcional do DNS interno para gateways que não anunciam servidores DNS. |
| `test_hosts` | Nomes internos resolvidos por `test` e roteados por este cliente. |
| `databases` | Alvos TCP verificados por `test`; hostnames também viram rotas exatas. |
| `enabled` | Booleano opcional. Quando `false`, o cliente não participa da geração. |

O gerador rejeita nomes, índices, portas e domínios duplicados; relação ambígua entre
domínios pai e filho; caminhos inseguros; endereços inválidos; e CIDRs sobrepostos
entre clientes. Um banco declarado por IP precisa estar contido em uma das sub-redes
do respectivo cliente.

Uma rota do tipo IP pode receber um nome DNS local opcional pela interface. A UI
sugere `servicename.internal`; o valor é armazenado junto ao cliente desta forma:

```json
"routes": [
  {
    "type": "ip",
    "value": "10.20.0.80",
    "alias": "servicename.internal"
  }
]
```

O alias deve ser um domínio exato e globalmente não ambíguo. Seu endereço precisa
ter uma rota IP exata no mesmo cliente. A remoção ou transferência dessa rota
também remove o alias anterior. O recurso não altera `/etc/hosts` e não depende do
DNS interno da VPN. O sing-box responde o alias com um FakeIP reservado e, depois
que a conexão entra no TUN, troca esse destino pelo IP real com
`override_address` antes de enviá-lo ao SOCKS5. Assim, o alias continua funcionando
quando a rede remota coincide com uma rede ligada diretamente ao host.

No macOS, a interceptação de DNS do sing-box só alcança consultas que atravessam o
TUN. O resolvedor do sistema costuma ser o próprio roteador da LAN, que fica fora
do túnel. Para fechar essa lacuna, o helper privilegiado escreve um arquivo
`/etc/resolver/<domínio>`
apontando para o endereço do TUN a cada aplicação de rotas, e o remove ao parar o
serviço. O escopo é restrito: apenas os nomes que só o túnel resolve — aliases e
domínios de cliente. Todo o restante do DNS continua indo para o resolvedor original
da máquina. Arquivos gravados por outras ferramentas no mesmo
diretório (Docker, minikube) carregam conteúdo diferente e nunca são removidos.

Quando uma rota IP fixa ou um range sobrepõe uma rede ligada diretamente ao host, a
UI mostra um alerta antes de salvar. O acesso pelo IP real não pode ser diferenciado
com segurança: o sistema pode preferir a LAN. Para um destino TCP exato, use o alias
local; para ranges, prefira rotas de domínio ou rotas `/32` com aliases. `ping` não
serve para validar esse caminho, pois o boundary SOCKS5 dos drivers transporta TCP.

### Adicionar um novo driver

O driver da conexão é um dado do cliente, não um literal espalhado pelo código. O
ponto de entrada é o registro `DRIVERS` em `vpnhub/drivers.py`: cada entrada carrega
o rótulo, se exige perfil importado, quais métodos de autenticação a imagem sabe
executar e quais capacidades e devices o container precisa.

A partir desse registro o resto se ajusta sozinho. A validação passa a aceitar o
driver, `GET /api/v1/drivers` o publica com suas capacidades e sua disponibilidade, e
o assistente de **Add connection** passa a oferecê-lo — já renderizando upload de
perfil ou campos de gateway conforme o que ele declara.

O que não é automático é a implementação. Um driver novo precisa de um plugin em
`drivers/plugins/` e de uma imagem em `drivers/images/`, e o plugin só precisa
traduzir o cliente do fornecedor para `VendorState`: firewall, proxy, socket de
controle, redação de segredos e ciclo de vida do desafio já são do agente, para que
um fornecedor novo não possa errá-los sutilmente.

O campo é `driver`. O antigo `type` não é mais aceito: lê-lo resolveria um valor
velho para o driver que por acaso for o padrão desta versão, o que no melhor caso
acerta por acidente.

## Tratamento dos perfis OpenVPN

Durante a geração, o bundle do cliente é copiado para a área ignorada e o perfil:

- é normalizado para quebra de linha LF;
- preserva certificados e chaves em blocos inline;
- valida arquivos usados por `ca`, `cert`, `key`, `pkcs12`, `tls-auth`,
  `tls-crypt` e diretivas equivalentes;
- converte referências relativas para caminhos absolutos em `/vpnhub/...`;
- rejeita caminhos absolutos locais e travessia com `..`;
- avisa quando existem múltiplas diretivas `remote`;
- preserva o hostname de `remote` no `.ovpn` local original.

Antes de cada `start` ou `restart`, a API e o CLI consultam o resolvedor DNS do host
para a primeira diretiva `remote` e substituem somente o hostname da cópia efêmera
em `generated/` por um endereço IP. Essa cópia é trocada atomicamente e permanece
fora do Git. O perfil original continua sendo a fonte durável, portanto uma mudança
de DNS é incorporada no próximo início ou reinício, sem gravar permanentemente um
IP que pode expirar. Uma conexão que já está ativa continuará no endpoint atual até
ser reconectada.

Se o domínio não puder ser resolvido, o container não é iniciado e o último perfil
gerado válido não é substituído. Isso fornece um erro acionável antes de o driver
subir, sem alterar o `.ovpn`, certificados ou credenciais locais. Os endereços
resolvidos também são o que o kill switch libera: sem eles a política não teria o que
permitir. Para um perfil Azure, isso inclui tanto o gateway VPN quanto o serviço de
token Entra declarado no perfil, pois a troca do código de autorização acontece antes
de o túnel existir.

Os arquivos referenciados pelo perfil precisam de caminhos absolutos dentro do
container, então o bundle é montado somente-leitura em `/vpnhub/config` e as
referências relativas são reescritas para esse prefixo.

Prontidão não usa destino público. Numa VPN corporativa split-tunnel, endereços como
Cloudflare ou GitHub podem continuar fora das rotas recebidas e ser corretamente
bloqueados pelo kill switch — um healthcheck baseado neles reportaria falha justamente
quando tudo está certo. O healthcheck do container pergunta ao próprio driver, que só
responde saudável com túnel estabelecido, kill switch carregado e endpoint aceitando;
a sonda do host conclui um handshake SOCKS5 de verdade em vez de apenas abrir e fechar
a porta TCP.

Resolução e roteamento DNS pertencem ao sing-box nativo: domínios internos recebem
FakeIP para que o hostname original seja resolvido dentro do container pelo DNS da
VPN, enquanto os demais usam o resolvedor público do sing-box. Um `internal_dns`
explícito substitui esse caminho por DNS TCP através do SOCKS correspondente. A
prontidão continua local e não consulta destinos corporativos, evitando custo e
carga imprevisíveis nesses serviços.

A política Compose dos dois serviços é `restart: "on-failure:3"`: falhas de processo
são tentadas novamente de forma limitada, e a API interrompe o projeto se uma
inicialização solicitada por ela não ficar pronta. A ação `restart` recria somente o
projeto do cliente selecionado para aplicar o perfil e a política Compose atuais.
Não há loop infinito de reinicialização.

O botão **Logs** de cada conexão lê o projeto Compose completo, incluindo os
serviços `tunnel` e `socks`, mesmo quando os containers estão parados. A API limita
a consulta a 500 linhas por serviço por padrão e a interface não mantém um stream
em segundo plano. Quando o teste de conexão do assistente falha, o leitor é aberto
automaticamente após a parada de segurança, preservando o diagnóstico do container
finalizado.

O polling de status ocorre a cada dez segundos e é suspenso quando a aba fica em
segundo plano. Ao voltar para a aba, a atualização é retomada imediatamente. A API
mantém por dez segundos o resultado de cada sonda SOCKS5 usada pelo dashboard, de
modo que abas simultâneas não repitam a mesma conexão ao proxy. Start, restart,
onboarding e testes explícitos ignoram esse cache e sempre verificam o estado atual.
Quando a aplicação é executada pela bandeja, um monitor independente consulta as
transições a cada cinco segundos para que notificações do sistema continuem
funcionando com a interface fechada.

`FIREWALL_OUTBOUND_SUBNETS` não é usado para as redes internas. Essa opção pode
criar uma rota pela interface padrão do container, contornando justamente o túnel
que deveria transportar o tráfego.

## Ordem das regras de rota e DNS

A configuração gerada segue esta ordem:

1. inspecionar o tráfego para identificar protocolos e domínios;
2. interceptar DNS e encaminhá-lo ao módulo interno do sing-box — o que só alcança
   consultas que passam pelo TUN, daí os arquivos `/etc/resolver` no macOS;
3. opcionalmente rejeitar QUIC em UDP/443;
4. responder aliases locais com FakeIP e substituir pelo IP real dentro do sing-box;
5. rotear aliases e domínios de clientes para seus outbounds SOCKS5;
6. rotear CIDRs declarados para seus outbounds SOCKS5;
7. manter os demais destinos privados pela conexão direta;
8. usar o outbound direto como fallback final.

Sem `internal_dns`, os domínios do cliente usam o servidor FakeIP e são resolvidos
pelo container. Quando o override existe, o DNS interno é um servidor do tipo TCP
cujo `detour` aponta para o outbound SOCKS correspondente. A configuração segue o
formato atual de sing-box `1.13.14` e declara `dns-public` como
`route.default_domain_resolver`, sem depender da compatibilidade legada para
resolução implícita. O mapa entre hostnames e FakeIPs fica persistido em `cache.db`
no diretório de runtime para sobreviver a reloads. No macOS, o helper também limpa
o cache DNS do sistema após cada aplicação da configuração, inclusive quando o
conjunto de domínios não mudou; outras plataformas não recebem comandos de sistema
sem um host TUN provider próprio e validado. Consulte
[FakeIP](https://sing-box.sagernet.org/configuration/dns/server/fakeip/),
[DNS TCP](https://sing-box.sagernet.org/configuration/dns/server/tcp/),
[DNS Hosts](https://sing-box.sagernet.org/configuration/dns/server/hosts/),
[outbound SOCKS](https://sing-box.sagernet.org/configuration/outbound/socks/) e
[ações explícitas de rota](https://sing-box.sagernet.org/configuration/route/rule_action/).

## CLI

```text
python3 vpn.py gen [--skip-host-checks]
python3 vpn.py up [CLIENT ...]
python3 vpn.py down [CLIENT ...]
python3 vpn.py install
python3 vpn.py reload
python3 vpn.py deactivate
python3 vpn.py uninstall-service
python3 vpn.py status
python3 vpn.py shell CLIENT
python3 vpn.py test CLIENT
```

### `gen`

Valida a fonte e gera todos os artefatos de forma atômica. No modo normal:

- exige o sing-box no `PATH`;
- confere a versão exata;
- verifica colisões da rede TUN com interfaces locais detectáveis;
- executa `sing-box check -c` sobre a configuração ainda em staging.

Se qualquer etapa falhar, o diretório `generated/` anterior permanece intacto.

`--skip-host-checks` existe somente para desenvolvimento e testes offline. O
manifesto é marcado como não validado, e `install` recusa esse resultado.

### `up` e `down`

`up` executa uma geração completa e validada antes de iniciar os projetos Compose
selecionados. Sem nomes, inicia todos os clientes habilitados. Ele não recarrega o
sing-box automaticamente.

Depois de subir cada contêiner, `up` conclui o login pendente do mesmo jeito que a
API faz: se o driver pedir usuário e senha e houver credencial guardada no cofre do
sistema operacional, ele responde sozinho. Se o cofre estiver indisponível ou o item
estiver ausente ou inválido, o desafio continua visível para uma resposta transitória.
Se o pedido for algo que só o operador
produz — um código de uso único, por exemplo — ele imprime o desafio e o comando
`auth submit` para respondê-lo, em vez de deixar um contêiner esperando em silêncio
com o endpoint fechado.

`down` encerra os clientes selecionados ou todos quando nenhum nome é informado. O
serviço sing-box permanece ativo.

### `install`, `reload`, `deactivate` e `uninstall-service`

`install` verifica o manifesto e o SHA-256 do arquivo gerado antes de copiá-lo
atomicamente ao armazenamento local gerenciado. A operação não reinicia o serviço.

No macOS, `reload` usa o helper `io.vpnhub.helper`. Quando ele ainda não existe, a
operação solicita aprovação administrativa pelo prompt nativo e instala um
LaunchDaemon em `/Library/LaunchDaemons/`. O binário fixado e a configuração
validada são copiados para `/Library/Application Support/VPNHub/`, sob propriedade
de root; a configuração editável do projeto nunca é executada diretamente com
privilégio.

Antes de abrir o prompt, o instalador copia somente o helper empacotado e o binário fixado
para um diretório temporário privado em `/private/tmp`. Isso evita que as proteções
de privacidade do macOS impeçam o processo elevado de ler um projeto armazenado em
`Documents`. O diretório temporário é excluído assim que o comando de instalação
termina.

`deactivate` para o sing-box e remove os arquivos `/etc/resolver` gerenciados, sem
prompt: o helper continua instalado e uma nova ativação não pede senha de novo. É a
operação do dia a dia para desligar o roteamento.

`uninstall-service` remove tudo, e exige aprovação administrativa. A ordem importa:
primeiro pede `stop` ao daemon — enquanto vivo, é ele quem sabe quais arquivos de
resolver são seus — e só então descarrega o LaunchDaemon e apaga o plist, o helper,
o binário, os logs e o estado. O desinstalador root também varre resolvers órfãos a
partir do estado gravado, cobrindo o caso de um daemon que morreu sem passar pelo
`stop`. Arquivos de outras ferramentas no mesmo diretório não têm o marcador do VPN
Hub e nunca são removidos.

Na interface, o card **Host routing service** oferece **Stop service** e
**Remove routing helper**. Os mesmos fluxos estão em
`POST /api/v1/routing-service/stop` e `POST /api/v1/routing-service/uninstall`.
Fora do macOS não há helper instalado pelo VPN Hub, e a remoção falha
explicitamente em vez de mexer em units provisionadas pelo operador.

Saída e erros do sing-box ficam em `/Library/Logs/VPNHub/`. Cada aplicação ou
reinício explícito limpa os logs anteriores antes do novo processo, enquanto
reinícios automáticos do helper por falha preservam os logs da mesma tentativa. A
interface oferece **View logs** no card **Host routing service** e mostra o
último erro diretamente quando o serviço está **Stopped** ou **Failed**.

O sing-box escreve todos os níveis em stderr e deixa o stdout vazio. Separar os dois
só produzia um arquivo cheio e um vazio, então o helper redireciona ambos para o
mesmo `sing-box.log` e a interface mostra um fluxo único, em ordem cronológica real.
Apenas linhas `ERROR` ou `FATAL` são reportadas como último erro do serviço; sem
elas, o campo fica vazio em vez de rotular uma linha normal como falha.

O card também distingue um helper **desatualizado** de um helper quebrado. O cliente
compara a versão que o daemon responde no `ping` com a exigida por esta build: se ele
responde com outra versão, o estado é `outdated` — mostra as duas versões e o botão
vira **Update routing helper**. Silêncio total continua sendo `missing` ou `failed`,
que é outro problema.

Linux e Windows usam a mesma fronteira interna de gerenciamento. Hoje, o
backend Linux reinicia uma unit já provisionada chamada
`vpnhub-sing-box.service`; o backend Windows reinicia um serviço já provisionado
chamado `VPNHubSingBox`. O provisionamento privilegiado dessas duas plataformas
ainda não é feito automaticamente e resulta em instrução explícita, sem recorrer a
um serviço `sing-box` instalado por terceiros.

Como o VPN Hub não cria essas units, a unificação dos logs depende de como o
operador as configura. As duas saídas devem apontar para o mesmo
`data/logs/sing-box.log`:

```ini
[Service]
StandardOutput=append:/caminho/do/projeto/data/logs/sing-box.log
StandardError=append:/caminho/do/projeto/data/logs/sing-box.log
```

O leitor de logs consulta somente esse arquivo, em todas as plataformas.

### `drivers`

```bash
python3 vpn.py drivers list
python3 vpn.py drivers capabilities openvpn
python3 vpn.py drivers build fortinet
```

`list` mostra cada driver registrado, o que ele sabe executar e, quando indisponível,
o motivo. `build` constrói a imagem localmente e grava o que produziu; não exige
preparo nenhum.

### `host-tun`

Mostra quem cria a interface TUN no host, seu estado e as duas capacidades que ele
declara.

### `auth`

```bash
echo '{"otp": "123456"}' | python3 vpn.py auth submit cliente <challenge-id>
python3 vpn.py auth cancel cliente <challenge-id>
```

A resposta vem do stdin. Não existe flag de senha: uma lista de argumentos é legível
por `/proc` e acaba em todo diagnóstico que registre uma linha de comando.

### `status`

Exibe:

- estado do serviço sing-box;
- prontidão da interface TUN (`vpnhub0` no Linux; no macOS, onde o nome `utunN` é dinâmico, a API local confirma a ativação);
- igualdade entre os hashes da configuração gerada e instalada;
- estado e health check de cada container;
- disponibilidade das portas SOCKS5 em loopback.

### `shell` e `test`

`shell` abre `/bin/sh` dentro do container selecionado para diagnóstico.

`test` não usa o resolvedor do host. Quando há um override `internal_dns`, ele:

1. verifica a porta SOCKS5 do cliente;
2. envia consultas A e AAAA por TCP ao DNS interno através do SOCKS;
3. mostra os endereços e CNAMEs retornados;
4. abre uma conexão TCP para cada alvo configurado usando o mesmo túnel.

A verificação automática de MTU e a confirmação do outbound pela Clash API ainda
fazem parte do backlog.

## Primeiro uso

### 1. Cadastre o cliente

Adicione a entrada em `clients.json` e coloque os arquivos locais em
`clients/<name>/`.

### 2. Gere e valide

```sh
python3 vpn.py gen
```

### 3. Inicie a VPN

```sh
python3 vpn.py up acme
```

### 4. Teste antes de ativar o TUN do host

```sh
python3 vpn.py status
python3 vpn.py test acme
```

### 5. Instale e ative a configuração

```sh
python3 vpn.py install
python3 vpn.py reload
```

Na primeira implantação, adicione um cliente por vez. Confirme que a internet comum
continua direta, que o DNS interno responde somente pelo túnel esperado e que todos
os alvos TCP usam o cliente correto antes de cadastrar a próxima VPN.

## Desenvolvimento e validação offline

Os testes do repositório não iniciam VPN, não alteram rotas, não criam interface TUN,
não instalam arquivos de sistema e não reiniciam serviços.

```sh
python3 -m unittest discover -s tests -v
python3 -m py_compile vpn.py
python3 vpn.py gen --skip-host-checks
```

A validação completa ainda depende de perfis e credenciais reais, DNS anunciado
pelo gateway alcançável e provisionamento nativo do sing-box.

## Modelo de segurança

- As portas SOCKS5 são publicadas somente em `127.0.0.1`.
- Cada projeto Compose possui sua própria rede Docker.
- O kill switch é obrigatório e é do agente: política `default-deny` instalada antes
  de o endpoint existir, mais o fechamento do endpoint quando o túnel cai.
- Perfis, chaves e cópias geradas ficam fora do Git; credenciais duráveis ficam fora
  do sistema de arquivos da aplicação, no cofre nativo do usuário.
- O CLI nunca revela valores do cofre e não aceita senha em argumento ou variável de
  ambiente.
- Instalação da configuração e reload do serviço são ações separadas.
- No macOS, apenas o helper restrito roda como root; API, UI e containers não são
  elevados. A senha administrativa é tratada pelo sistema e não pelo VPN Hub.
- O helper aceita somente configuração sing-box limitada ao TUN local, outbounds
  direto/SOCKS5 em loopback, ciclo de vida e leitura limitada de logs.
- Valores fornecidos pelo usuário são passados a subprocessos como argumentos, sem
  interpolação em shell.

Os proxies SOCKS5 atuais não usam autenticação porque ficam restritos ao loopback do
host. Nunca altere a publicação para `0.0.0.0` sem rever completamente o modelo de
ameaças.

## Limitações atuais

- Somente OpenVPN é suportado.
- Gateways e perfis que não fornecem DNS precisam do override `internal_dns`.
- CIDRs sobrepostos são rejeitados em vez de desambiguados por processo ou porta.
- Não existe fluxo interativo de SAML, callback de navegador ou OTP.
- O monitoramento é acionado por comandos, sem watchdog em segundo plano.
- A descoberta assistida de rotas por DNS ainda está no backlog.

## Direção futura

A proposta geral vai além de simplesmente subir containers VPN. O objetivo de longo
prazo é oferecer uma camada local de operação: cadastro seguro, visibilidade do
estado, diagnóstico guiado, monitoramento, autenticação interativa e descoberta
controlada de destinos internos.

Essas ideias não devem comprometer as propriedades centrais do projeto: isolamento
entre clientes, proxies somente em loopback, mudanças revisáveis, ausência de
segredos no Git e falha explícita diante de uma política ambígua.
