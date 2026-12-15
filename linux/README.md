# DáUmBlock para Linux / ARMv7

Serviço DNS e painel web do DáUmBlock para Linux, incluindo TV Boxes RK322x com ARMv7 de 32 bits. O firmware ESP32 e o instalador Arduino permanecem independentes, sem alterações.

## Recursos

- Painel original em português: conta, login, dashboard, aparelhos, registros, listas, regras, controle parental e configurações DNS.
- DNS por UDP e TCP; DoH com TLS verificado e failover HTTPS. Falhas no modo DoH retornam `SERVFAIL`, sem downgrade silencioso para UDP. O modo UDP é uma escolha explícita no painel.
- FNV-1a de 64 bits, filtro Bloom de 16 KiB e índice de 32 buckets com o mesmo layout little-endian do firmware. Vetores conferem a implementação Go contra as funções C++ reais do ESP32.
- Índice mapeado em memória e confirmação por busca binária; não mantém a lista inteira como strings na RAM.
- Atualização em segundo plano, agendamento diário/semanal, publicação atômica e preservação do índice anterior em caso de falha. Mantém a geração atual e a anterior.
- Domínios permitidos e bloqueados, filtros nativos, categorias, aplicativos, SafeSearch, YouTube Restricted Mode e horário de pausa. Tabelas de filtros vêm do firmware original.
- Cache limitado a 256 respostas de até 4 KiB, TTL envelhecido e separação de consultas DNSSEC. Registros recentes limitados a 512 entradas e agregados diários de até 90 dias. Grava estatísticas a cada cinco minutos e ao encerrar.

As opções de Wi-Fi/AP e reinício/reset do ESP32 são adaptadas para Linux. Rede, SSH e reinicialização do equipamento ficam sob controle do sistema operacional; o painel não executa comandos de shell.

## Compilar

Requer Go **1.26+**. Python 3 e um compilador C++ são usados somente para regenerar/verificar recursos e vetores, não pelo serviço instalado.

```sh
cd linux
go test -race ./...
go vet ./...
python3 tools/check_esp32_compat.py
CGO_ENABLED=0 go build -trimpath -o build/daumblock ./cmd/daumblock
```

No notebook, gerar o binário ARMv7 sem compilador C/C++ ARM:

```sh
CGO_ENABLED=0 GOOS=linux GOARCH=arm GOARM=7 \
  go build -trimpath -ldflags='-s -w' \
  -o build/daumblock-linux-armv7 ./cmd/daumblock
```

O binário inclui painel, logos e tabelas; não é necessário instalar Go na TV Box.

## Testar localmente

```sh
./build/daumblock serve --data ./data \
  --dns 127.0.0.1:5353 --http 127.0.0.1:3000
```

Abra `http://127.0.0.1:3000`, crie a conta e acompanhe a sincronização. A senha tem no mínimo oito caracteres, PBKDF2-HMAC-SHA256 com salt aleatório e 600.000 iterações. Sessões usam cookies aleatórios, HttpOnly e SameSite=Strict. O estado fica em um diretório privado.

```sh
dig @127.0.0.1 -p 5353 example.org
dig @127.0.0.1 -p 5353 example.org +tcp
```

**5353 é a porta de teste.** Configure a porta 53 antes de apontar o DNS do roteador para a caixa. O painel informa quando o serviço ainda está na porta de teste.

Para importar uma lista local com o serviço parado:

```sh
./build/daumblock import --data ./data minha-lista.txt
./build/daumblock check --data ./data ads.example child.ads.example
```

## Instalar com systemd

Copie o binário ARMv7, `install-systemd.sh` e `systemd/` para a caixa, preservando a estrutura da pasta `linux/`:

```sh
sudo sh ./install-systemd.sh ./build/daumblock-linux-armv7
sudo systemctl enable --now daumblock
```

O instalador cria o usuário `daumblock`, preserva `/etc/default/daumblock` existente e instala o serviço. Os padrões são DNS em `127.0.0.1:5353` e painel em `127.0.0.1:3000`.

No notebook, abra um túnel e acesse `http://127.0.0.1:3000`:

```sh
ssh -L 3000:127.0.0.1:3000 USUARIO@IP_DA_CAIXA
```

**A primeira conta só pode ser criada por uma conexão local ou túnel SSH.** O túnel também protege as credenciais quando o painel usa HTTP. O painel aceita IPs locais e o hostname local, verifica origem e bloqueia DNS rebinding.

Para atender a LAN, reserve o IP da caixa no DHCP, confira a porta 53 com `sudo ss -lntup` e edite `/etc/default/daumblock` com o IP real:

```ini
DAUMBLOCK_DNS=10.100.100.119:53
DAUMBLOCK_HTTP=127.0.0.1:3000
```

```sh
sudo systemctl restart daumblock
dig @10.100.100.119 example.org
dig @10.100.100.119 example.org +tcp
```

Teste em um cliente antes de alterar o DHCP do roteador. O DNS responde a clientes loopback, privados e link-local. A unidade systemd usa usuário dedicado, capacidade para portas baixas e limites de memória de 128 MiB (high) / 192 MiB (max). O processo tem limite de heap suave de 128 MiB. O estado fica em `/var/lib/daumblock`.

### Consultas por IPv4 e IPv6

`--dns` e `DAUMBLOCK_DNS` aceitam até oito endereços separados por vírgula, todos na mesma porta. Cada endereço atende UDP e TCP. Para usar IPv4 e o IPv6 link-local da placa, consulte `ip -6 address` e substitua os endereços e a interface no exemplo:

```ini
DAUMBLOCK_DNS=192.168.18.203:53,[fe80::8dca:d1a6:8896:58c0%end0]:53
```

Após reiniciar o serviço, teste de outro cliente na mesma LAN. O sufixo `%enp1s0` identifica a interface **do cliente**, que pode ter outro nome:

```sh
dig @192.168.18.203 example.org
dig -6 @fe80::8dca:d1a6:8896:58c0%enp1s0 example.org
dig -6 @fe80::8dca:d1a6:8896:58c0%enp1s0 doubleclick.net AAAA +tcp
```

Configure o DNS IPv6 da LAN no roteador (RDNSS/DHCPv6) para anunciar o endereço link-local da caixa. O roteador precisa associá-lo à interface LAN; os sufixos de interface nos comandos acima são locais a cada equipamento. O endereço link-local funciona na mesma rede, sem depender do prefixo público recebido da operadora. Esta versão aceita clientes loopback, privados/ULA e link-local; clientes com origem IPv6 pública são recusados.

DNS alternativos anunciados por IPv4 ou IPv6 podem contornar o filtro. Reserve também o IPv4 da caixa e renove a configuração de rede dos clientes após ajustar o DHCP/RA. O tipo de registro `AAAA` e a opção de bloquear anúncios IPv6 são independentes do protocolo usado para chegar ao servidor: consultas A e AAAA funcionam por ambos.

## Formato e limites

- Aceita domínios, hosts de bloqueio (`0.0.0.0`, `127.0.0.1`, `::`, `::1`), `*.dominio` e regras simples `||dominio^`. Regex, exceções ABP e opções não são interpretadas; use a seção de permissões para exceções específicas.
- Até um milhão de entradas antes da deduplicação, 64 MiB por fonte e linhas de até 4 KiB. Exceder os limites faz a atualização falhar e preserva o índice anterior.
- O formato `.bin`/`.idx` é compatível, mas índices grandes do Linux podem exceder a flash física do ESP32. Configuração JSON, contas e estatísticas não são migradas automaticamente.
- O hash é não criptográfico: colisões de 64 bits são possíveis. O Bloom mantém 16 KiB; listas grandes aumentam seus falsos positivos, sempre confirmados por busca binária antes de bloquear.
- Mudanças nas fontes entram no índice após uma sincronização completa bem-sucedida. Regras manuais e opções de proteção são aplicadas diretamente.
- Aparelhos aparecem pelas consultas e podem ser renomeados. Não há varredura NetBIOS/mDNS nem anúncio automático de hostname `.local` nesta versão.
- Encaminha DNSSEC, sem validação DNSSEC local. Bloqueio DNS não substitui filtros de conteúdo do navegador.
- Cross-build e testes em QEMU Cortex-A7 verificam ARMv7; consumo, temperatura e estabilidade na placa física são uma validação adicional.

## Validação na RK322x

Em 14/12/2026, o binário foi validado em uma RK322x ARMv7 física com 970 MiB de RAM e Armbian/Ubuntu 26.04. Os testes de hashes, DNS e API passaram na placa. O painel foi testado no navegador por túnel SSH, incluindo login, abas, estatísticas e logout, também após reiniciar o serviço.

As duas listas padrão carregaram 207.468 hashes únicos. Bloqueio por UDP/TCP, subdomínios, regras A/AAAA, consultas externas por DoH e cache passaram. Uma carga local de 1.000 consultas, com oito clientes concorrentes e mistura de bloqueios e respostas em cache, terminou sem erros em 1,81 s. Esse resultado mede o teste em loopback, não a capacidade sustentada da rede.

Durante o teste curto de conta, sincronização e DNS, o pico de RSS observado foi de aproximadamente 16,2 MiB. A temperatura observada ficou entre 62 e 66 °C e voltou a 62 °C em repouso. Esses valores dependem da placa, da refrigeração e das listas; operação prolongada ainda precisa ser acompanhada. O teste usou portas locais 5353/3000, sem modificar DNS, DHCP ou SSH do equipamento.

O atendimento simultâneo IPv4/IPv6 foi validado depois na LAN: 16 casos cobrindo A/AAAA, UDP/TCP, bloqueio e resolução por DoH/cache passaram, usando o IPv6 link-local da placa. Os testes automatizados também verificam coexistência com sockets IPv4, encerramento dos listeners e liberação de portas se algum endereço falhar na inicialização.

## Recursos compartilhados e testes de navegador

O HTML e os logos são gerados de `web_ui.h` e `logo_assets.h`; as adaptações Linux estão em `internal/app/assets/linux.js`. As tabelas vêm de `hash_engine.h`. Não edite os recursos gerados diretamente.

```sh
python3 tools/generate_assets.py
python3 tools/check_esp32_compat.py
```

Com Node.js 24+:

```sh
CGO_ENABLED=0 go build -o build/daumblock ./cmd/daumblock
cd tests/browser
npm ci
npx playwright install --with-deps chromium
npm test
```

O teste usa estado temporário e portas locais: cria a conta no navegador, realiza um bloqueio DNS real e verifica registros, aparelhos, configurações e logout. Não modifica o DNS do computador nem da rede. A CI também executa os testes Go em ARMv7 emulado.
