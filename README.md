<a id="readme-top"></a>

<div align="center">
  <img src="./docs/identidade/sonda.png" alt="Símbolo do Sonda" width="116">
  <h1>Sonda</h1>
  <p><strong>Analisador de redes e soberania digital</strong></p>
  <p>Capture tráfego de rede no Linux, acompanhe a atividade das interfaces e inspecione cada pacote.<br>
  O Sonda é um projeto de código aberto com processamento local e interface em português brasileiro.</p>
  <p>
    <img src="https://img.shields.io/badge/status-desenvolvimento%20ativo-E6A23C?style=flat-square" alt="Desenvolvimento ativo">
    <img src="https://img.shields.io/badge/vers%C3%A3o-0.4.1-198765?style=flat-square" alt="Versão 0.4.1">
    <img src="https://img.shields.io/badge/licen%C3%A7a-GPLv3-3DA639?style=flat-square&logo=gnu&logoColor=white" alt="GPLv3">
    <a href="https://www.kernel.org/"><img src="https://img.shields.io/badge/Linux-desktop-FCC624?style=flat-square&logo=linux&logoColor=111827" alt="Linux"></a>
  </p>
  <p>
    <a href="https://isocpp.org/"><img src="https://img.shields.io/badge/C%2B%2B-23-00599C?style=flat-square&logo=cplusplus&logoColor=white" alt="C++23"></a>
    <a href="https://www.qt.io/"><img src="https://img.shields.io/badge/Qt-6-41CD52?style=flat-square&logo=qt&logoColor=white" alt="Qt 6"></a>
    <a href="https://www.tcpdump.org/"><img src="https://img.shields.io/badge/libpcap-captura-176B87?style=flat-square" alt="libpcap"></a>
    <a href="https://sites.google.com/site/fullycapable/"><img src="https://img.shields.io/badge/libcap-privil%C3%A9gios-4D606B?style=flat-square" alt="libcap"></a>
    <a href="https://sqlite.org/"><img src="https://img.shields.io/badge/SQLite-3-003B57?style=flat-square&logo=sqlite&logoColor=white" alt="SQLite 3"></a>
  </p>
  <p>
    <a href="https://gcc.gnu.org/"><img src="https://img.shields.io/badge/GCC-GNU-A42E2B?style=flat-square&logo=gnu&logoColor=white" alt="GCC"></a>
    <a href="https://clang.llvm.org/"><img src="https://img.shields.io/badge/Clang-LLVM-262D3A?style=flat-square&logo=llvm&logoColor=white" alt="Clang"></a>
    <a href="https://cmake.org/"><img src="https://img.shields.io/badge/CMake-build-064F8C?style=flat-square&logo=cmake&logoColor=white" alt="CMake"></a>
    <a href="https://ninja-build.org/"><img src="https://img.shields.io/badge/Ninja-build-555555?style=flat-square" alt="Ninja"></a>
    <a href="https://google.github.io/googletest/"><img src="https://img.shields.io/badge/GoogleTest-testes-4285F4?style=flat-square&logo=google&logoColor=white" alt="GoogleTest"></a>
  </p>
  <p>
    <a href="#interface-da-aplicação">Galeria</a> ·
    <a href="#protocolos-suportados">Protocolos</a> ·
    <a href="#soberania-digital-brasileira">Soberania digital</a> ·
    <a href="#compilação-e-execução">Compilação</a> ·
    <a href="#instalação-e-permissões">Permissões</a> ·
    <a href="#roadmap">Roadmap</a>
  </p>
</div>

## Apresentação

O Sonda permite acompanhar uma sessão de captura desde a escolha da interface até a leitura dos bytes de um pacote. A versão **0.4.1** permite acompanhar tráfego ao vivo ou abrir um PCAP, filtrar registros e examinar fluxos bidirecionais. A análise da infraestrutura brasileira e das dependências internacionais é o objetivo de longo prazo do projeto.

## Interface da aplicação

<table>
  <tr>
    <td align="center" width="50%">
      <strong>Visão geral</strong><br>
      <a href="./docs/prints/visao-geral.webp" title="Ampliar — Visão geral"><img src="./docs/prints/visao-geral.webp" alt="Atividade da rede, interfaces disponíveis e informações do ambiente" title="Visão geral" width="100%"></a>
    </td>
    <td align="center" width="50%">
      <strong>Captura de tráfego</strong><br>
      <a href="./docs/prints/captura.webp" title="Ampliar — Captura de tráfego"><img src="./docs/prints/captura.webp" alt="Taxas, volume, duração e limites de retenção da sessão" title="Captura de tráfego" width="100%"></a>
    </td>
  </tr>
  <tr>
    <td align="center" width="50%">
      <strong>Inspeção de pacotes</strong><br>
      <a href="./docs/prints/pacotes.webp" title="Ampliar — Inspeção de pacotes"><img src="./docs/prints/pacotes.webp" alt="Tabela de pacotes e campos de um datagrama UDP selecionado" title="Inspeção de pacotes" width="100%"></a>
    </td>
    <td align="center" width="50%">
      <strong>Seleção de interfaces</strong><br>
      <a href="./docs/prints/interfaces.webp" title="Ampliar — Seleção de interfaces"><img src="./docs/prints/interfaces.webp" alt="Seletor de interfaces de rede agrupadas por categoria" title="Seleção de interfaces" width="100%"></a>
    </td>
  </tr>
</table>

*Galeria da versão 0.3.1. Alguns identificadores de rede e conteúdos de pacotes foram ocultados para preservar a privacidade.*

## Funcionalidades implementadas

- **Descoberta de interfaces** com classificação, endereços IPv4 e IPv6 e atualização manual.
- **Captura passiva** com controle de sessão e um auxiliar isolado para a abertura da interface.
- **Monitoramento** de volume, taxas e descartes, com histórico de atividade dos últimos 30 segundos.
- **Inspeção de pacotes** com tabela, árvore de protocolos e destaque dos bytes selecionados em hexadecimal e ASCII.
- **Filtros de exibição** por protocolo, endereço, prefixo CIDR, porta, comprimento, pergunta DNS e estado da decodificação.
- **Conexões observadas** com pesquisa, ordenação e totais por sentido independentes da retenção da tabela.
- **Arquivos PCAP** com leitura incremental, cancelamento e exportação manual dos registros retidos, visíveis ou selecionados.
- **Preferências locais** para tema claro ou escuro e interface de rede selecionada.

## Protocolos suportados

| Camada | Protocolos e formatos |
|---|---|
| Enlace | Ethernet II, VLAN 802.1Q, Linux SLL/SLL2, DLT_NULL, DLT_LOOP |
| Rede | ARP, IPv4, IPv6, ICMP, ICMPv6 |
| Transporte | TCP, UDP |
| Aplicação | DNS (A, AAAA, CNAME, NS, PTR, MX e TXT, entre os registros suportados) |

O inspetor diferencia registros decodificados, parciais, truncados, malformados e não suportados. Comprimentos originais e capturados permanecem acessíveis. Não há remontagem de fragmentos IP ou fluxos TCP, descriptografia, consulta DNS externa ou validação matemática de checksums. O Sonda não identifica HTTP, TLS ou QUIC apenas pela porta. Consulte a [referência de decodificação](docs/protocolos.md).

## Soberania digital brasileira

Para avaliar a autonomia tecnológica brasileira, o projeto pretende identificar quais redes sustentam as comunicações no país, onde a infraestrutura nacional está concentrada e quais serviços dependem de fornecedores internacionais. A versão 0.4.1 permite observar o tráfego e inspecionar os protocolos. A tela de soberania ainda está vazia.

O [modelo de soberania](docs/arquitetura.md#soberania-digital) separa localização estimada do IP, organização titular do recurso, país de registro e controle empresarial verificável. A análise futura deverá indicar a fonte, a data e o grau de confiança de cada informação e preservar os casos desconhecidos.

A localização estimada de um IP não comprova a residência dos dados ou o caminho percorrido. O projeto não atribui risco exclusivamente pela nacionalidade de um fornecedor.

## Arquitetura

O processo auxiliar `sonda-capture` abre a interface autorizada, descarta as capabilities e encaminha os registros e as estatísticas pelo socket local. A aplicação principal valida as mensagens e decodifica os pacotes em uma thread sem privilégios. A interface recebe os registros em lotes.

```mermaid
flowchart TD
    A[Interface de rede] --> B[sonda-capture com libpcap]
    B --> C[Socket Unix local]
    C --> D[Leitor da sessão]
    D -->|Pacotes| E["Decodificador C++23"]
    K[PCAP local] --> D
    E --> L[Agregação por fluxo e destino]
    L --> M[Conexões observadas]
    L --> F[Fila limitada]
    F --> G[Retenção, filtros e inspetor em Qt 6]
    G --> N[Exportação manual PCAP]
    D -->|Estatísticas| H[Painel e gráficos em Qt 6]
    I[Preferências da interface] <--> J[SQLite local]
```

A fila de entrada aceita até 4.096 registros ou 8 MiB. A tabela mantém por padrão até 10.000 registros ou 32 MiB. Em ambos os casos vale o primeiro limite atingido. A remoção por retenção é contabilizada separadamente das perdas no IPC. Veja a [arquitetura técnica](docs/arquitetura.md).

## Tecnologias utilizadas

| Tecnologia | Aplicação |
|---|---|
| [C++23][cpp-url] | Motor de captura, decodificação, concorrência, estruturas e gerenciamento de recursos |
| [Qt 6][qt-url] | Aplicação desktop, modelos de tabela, gráficos, temas e recursos |
| [libpcap][pcap-url] | Enumeração de interfaces, captura ao vivo e leitura e gravação de PCAP |
| [libcap][cap-url] | Verificação e redução de capabilities no Linux |
| [SQLite][sqlite-url] | Persistência local de configurações |
| [GCC][gcc-url] e [Clang][clang-url] | Compiladores C++23 e instrumentação com sanitizadores. O alvo opcional de fuzzing usa Clang |
| [CMake][cmake-url] | Organização dos módulos e configuração da compilação |
| [Ninja][ninja-url] | Execução incremental da compilação |
| [GoogleTest][gtest-url] | Testes unitários e de integração, em conjunto com CTest |
| [Linux][linux-url] | Plataforma inicial, sockets Unix, capabilities e isolamento de processos |

## Desempenho e testes

### Observação em rede real

Em uma sessão de Wi-Fi da versão 0.3.1, **distinta das sessões exibidas na galeria**, o Sonda contabilizou **206.027 pacotes e 176,6 MiB em 7 minutos e 48 segundos**. O canal IPC registrou zero perdas e o sistema reportou zero descartes. A tabela reteve 9.128 registros e removeu 196.899 antigos ao atingir o limite de 32 MiB.

Esses números descrevem uma sessão específica. A carga e as condições da rede variam. Para comparar versões, use os ensaios sintéticos descritos em [Desempenho da captura e da decodificação](docs/desempenho.md).

### Validação local

Após [compilar em Release](#compilação-e-execução), execute a suíte e os dois benchmarks separadamente.

```bash
ctest --preset release
./build/release/sonda_benchmark --ipc
QT_QPA_PLATFORM=offscreen ./build/release/sonda_benchmark
```

O primeiro benchmark mede o encaminhamento de rajadas pelo canal local. O segundo mede decodificação, saturação da fila e resposta da interface. Consulte a [configuração de sanitizadores](docs/arquitetura.md#validação-de-desenvolvimento).

A suíte padrão reúne 110 testes e funciona offline com arquivos PCAP sintéticos temporários, um auxiliar de testes separado e o plugin Qt `offscreen`.

O auxiliar instalado não aceita caminhos de arquivo. O [teste real em loopback](#homologação-em-loopback-autorizado) é opcional e exige autorização.

## Estrutura do projeto

| Diretório | Responsabilidade |
|---|---|
| [src/app](src/app) e [src/core](src/core) | Inicialização, configurações e tipos compartilhados |
| [src/helper](src/helper) | Executável de captura e redução de privilégios |
| [src/capture](src/capture) | Descoberta, fontes de pacotes, IPC, sessões e estatísticas |
| [src/protocols](src/protocols) | Leitura e decodificação dos protocolos |
| [src/analysis](src/analysis) | Filtros de exibição, fluxos e totais por destino |
| [src/ui](src/ui) e [resources](resources) | Janelas, modelos, gráficos, temas e ícones |
| [src/storage](src/storage) | Preferências locais em SQLite |
| [src/sovereignty](src/sovereignty) | Modelo de dados para as análises futuras |
| [tests](tests) e [benchmarks](benchmarks) | Testes automatizados e medições sintéticas |
| [docs](docs) | Arquitetura, protocolos, medições e imagens do projeto |

## Compilação e execução

São necessários Linux 5.9 ou superior com glibc 2.34 ou superior, compilador C++23, CMake 3.22 ou superior, Ninja, pkg-config, Qt 6.4 ou superior (Widgets e SVG), libpcap com suporte a SLL2, libcap e SQLite 3. Os testes usam GoogleTest e CTest. No CachyOS e no Arch Linux, instale as dependências pelo gerenciador do sistema.

```bash
sudo pacman -S --needed gcc cmake ninja pkgconf qt6-base qt6-svg libpcap libcap sqlite gtest git
```

Para obter a branch `main` após a publicação no GitHub, use Git.

```bash
git clone --branch main https://github.com/auhauhbr/sonda.git
cd sonda
```

Na raiz do projeto, execute o preset desejado como usuário comum.

```bash
cmake --preset debug
cmake --build --preset debug
ctest --preset debug
./build/debug/sonda
```

```bash
cmake --preset release
cmake --build --preset release
ctest --preset release
./build/release/sonda
```

O CMake usa bibliotecas do sistema. Para compilar sem a suíte e os benchmarks, configure com `-DBUILD_TESTING=OFF`. Uma instalação local sem privilégios pode ser feita com `cmake --install build/release --prefix "$HOME/.local"`. Ela não concede permissões de captura.

### Inicialização no CachyOS

Use primeiro o executável do build como usuário comum. Desde a versão 0.3.0, o Sonda remove apenas um conjunto herdável isolado e exige conjuntos vazios antes de iniciar o Qt. Confira o contexto da sessão com `grep '^Cap' /proc/$$/status`. Se a sessão propaga capabilities ambientes, use `setpriv --inh-caps=-all --ambient-caps=-all ./build/release/sonda` para iniciar sem propagá-las. Esse comando não concede permissões. A [arquitetura](docs/arquitetura.md#fronteira-de-privilégio) descreve as recusas e a verificação final.

### Primeiros passos

1. Abra o Sonda como usuário comum. A aplicação lista as interfaces sem iniciar uma captura. Use **Atualizar** ou **F5** na visão geral para refazer a consulta.
2. Escolha a interface pela tabela ou pelo seletor superior. Confira o identificador técnico. A fonte `any` pode incluir múltiplas interfaces e registrar o mesmo tráfego mais de uma vez.
3. Em **Captura**, ajuste o tamanho máximo por pacote, buffer, timeout e limites de retenção. Os ajustes valem para a próxima sessão. Para capturar ao vivo, o auxiliar precisa de [permissão de captura](#instalação-e-permissões).
4. Clique em **Iniciar captura**. Observe taxas, volumes e descartes na visão geral ou no painel detalhado. O gráfico mantém até 30 segundos de amostras. Um travessão indica informação indisponível.
5. Em **Pacotes**, selecione uma linha. A tabela mostra os endereços, protocolo, comprimento capturado e resumo. Expanda as camadas e selecione um campo para destacar o intervalo no hexadecimal e no ASCII. Ctrl+C copia a linha na tabela ou o valor na árvore. O menu de contexto permite copiar uma célula. É possível redimensionar os painéis e colunas, selecionar trechos e copiar manualmente com Ctrl+C. Tenha cuidado com o histórico da área de transferência.
6. Clique em **Interromper**. Os registros retidos ficam disponíveis para inspeção. Se houver dados, use **Limpar sessão** em **Captura** antes de iniciar outra. Fechar a aplicação também encerra a captura.

**Configurações** alterna entre os temas escuro e claro. **Sobre** apresenta o projeto e a licença. A visão geral identifica as versões do sistema e das bibliotecas. A classificação das interfaces usa libpcap e sysfs. A associação a contêineres é uma estimativa sinalizada. Descrições conhecidas aparecem em português e identificadores técnicos são preservados.

### Filtros, conexões e PCAP

Em **Pacotes**, use **Abrir PCAP** para analisar um arquivo local sem ativar o auxiliar. Para interromper a leitura, use **Cancelar**. O que já foi processado continua disponível dentro dos limites de retenção.

Durante ou após a sessão, digite uma expressão como `tcp && ip.addr == 192.168.1.0/24` ou `dns.qname contains "example.org"` e pressione Enter. O menu do botão direito oferece filtros pelos campos da linha. **Limpar** remove o filtro sem apagar a sessão.

Em **Conexões**, selecione um fluxo e clique em **Ver pacotes do fluxo**. Os totais incluem registros já analisados que saíram da tabela. O painel indica a cobertura da inspeção. Um fluxo observado por si só não comprova uma conexão TCP estabelecida.

Depois da parada e da entrega do último lote, use **Exportar PCAP** para escolher os registros. Para selecionar linhas, use Ctrl ou Shift. Confira o total antes de confirmar. Durante a gravação, **Cancelar** solicita a interrupção antes da publicação do arquivo. Veja o [guia de filtros, fluxos e PCAP](docs/analise.md) para consultar a sintaxe, a classificação de direção e os limites da análise.

## Instalação e permissões

A GUI recusa root, identidades real e efetiva diferentes e capabilities adicionais. No Linux, a abertura de [AF_PACKET](https://man7.org/linux/man-pages/man7/packet.7.html) requer `CAP_NET_RAW` no namespace que governa a rede. É a única capability prevista. O Sonda mantém a promiscuidade desativada, sem configurar modo monitor ou alterar interfaces. Nunca conceda `CAP_NET_ADMIN`, setuid ou capabilities à GUI. Políticas locais podem impedir a abertura mesmo com a capability correta.

### Conferir a instalação sem privilégios

Com o preset Release e o prefixo de compilação padrão `/usr/local`, valide o layout em um diretório temporário. O diagnóstico informa o caminho resolvido e confere a execução pela conta atual, sem iniciar o auxiliar, abrir interface ou criar banco. Ele não certifica a segurança da instalação.

```bash
stage=$(mktemp -d)
cmake --install build/release --prefix "$stage"
"$stage/bin/sonda" --verificar-auxiliar
stat -c '%a %U:%G %n' "$stage/bin/sonda" "$stage/libexec/sonda/sonda-capture"
```

O atalho `share/applications/sonda.desktop` usa `Icon=sonda`. A instalação inclui `share/icons/hicolor/512x512/apps/sonda.png`. O Qt incorpora o mesmo PNG, inclusive para execução fora da instalação.

Espere `$stage/libexec/sonda/sonda-capture`, GUI com modo 0755 e auxiliar com 0750. Esse prefixo de teste, a árvore de build e diretórios pessoais nunca devem receber capabilities.

### Instalação protegida pelo administrador

Use somente artefatos Release revisados, sem sanitizadores, de origem confiável e sob controle administrativo. Confira os hashes contra a compilação revisada. Não execute scripts de instalação de uma árvore gravável por terceiros como root. O exemplo usa o prefixo padrão configurado na compilação. Alterar apenas `--prefix` na instalação não muda o caminho autorizado para um auxiliar privilegiado.

O grupo dedicado `sonda-capture` deve existir, ter GID diferente de zero e conter exclusivamente pessoas autorizadas a observar **todas** as interfaces suportadas. A autorização pelo grupo permite usar o protocolo diretamente. Não há lista de controle por interface. Após mudanças de grupo, inicie uma nova sessão de usuário.

1. Antes de instalar, confira com `namei -l` a raiz, `/usr`, `/usr/local`, `bin` e `libexec`. Exija diretórios reais de root sem escrita por grupo ou outros, inclusive por ACL. Recuse links simbólicos, destinos não confiáveis e diretórios controlados por usuários. Em atualizações, encerre as sessões e revogue a capability anterior antes de substituir arquivos.
2. Em um terminal administrativo, a partir da compilação protegida, instale os dois arquivos regulares. Os comandos abaixo são manuais.

   ```bash
   aux=/usr/local/libexec/sonda/sonda-capture
   install -d -o root -g root -m 0755 /usr/local/libexec/sonda
   install -o root -g root -m 0755 build/release/bin/sonda /usr/local/bin/sonda
   install -o root -g sonda-capture -m 0750 build/release/libexec/sonda/sonda-capture "$aux"
   namei -l /usr/local/bin/sonda "$aux"
   stat -c '%a %U:%G %h %n' "$aux"
   readelf -lW "$aux"
   readelf -dW "$aux"
   env -i /lib64/ld-linux-x86-64.so.2 --list "$aux"
   ```

   Para disponibilizar o atalho e a marca na instalação administrativa, confira também os diretórios de destino sob `/usr/local/share`. Use os mesmos critérios de proteção e a mesma origem revisada.

   ```bash
   install -D -o root -g root -m 0644 resources/sonda.desktop /usr/local/share/applications/sonda.desktop
   install -D -o root -g root -m 0644 docs/identidade/sonda.png /usr/local/share/icons/hicolor/512x512/apps/sonda.png
   ```

3. No CachyOS x86-64, confira o interpretador acima, `GNU_RELRO`, pilha sem execução e `NOW PIE`. Exija auxiliar `750 root:sonda-capture` com um único link. Revise também cada biblioteca resolvida e suas dependências com `readelf -dW` e `namei -l`. Verifique os destinos reais de links do sistema. Rejeite RPATH, RUNPATH, carregamento de plugins externos e qualquer caminho gravável por usuários comuns. Confira a configuração e o cache do carregador, inclusive `/etc/ld.so.preload` se presente. Repita a revisão após atualizações.
4. Somente após essas verificações, o administrador pode conceder a capability ao arquivo protegido. Confira que a única saída de `getcap` é a do auxiliar com `cap_net_raw=ep`.

```bash
setcap cap_net_raw=ep /usr/local/libexec/sonda/sonda-capture
getcap /usr/local/bin/sonda /usr/local/libexec/sonda/sonda-capture
```

Para revogar, o administrador usa `setcap -r /usr/local/libexec/sonda/sonda-capture`. A aplicação e o build não concedem permissões de captura. Consulte a [fronteira de privilégio](docs/arquitetura.md#fronteira-de-privilégio).

### Homologação em loopback autorizado

Volte à conta comum. Execute `/usr/local/bin/sonda --verificar-auxiliar` e confira o caminho exato. Use `/usr/local/bin/sonda`, selecione somente `lo` e inicie a captura. Verifique a abertura sem tráfego, a resposta dos controles e a interrupção. Reinicie a sessão e, em um intervalo com tráfego local autorizado e conhecido, confira se aparecem registros, comprimentos e bytes coerentes.

Durante a captura, identifique os processos com `ps -C sonda,sonda-capture -o pid,ppid,user,comm`. Para cada PID, confira os campos `Uid`, `CapInh`, `CapPrm`, `CapEff`, `CapAmb` e `NoNewPrivs` em `/proc/PID/status`. Os quatro conjuntos indicados devem estar zerados após a ativação e o auxiliar deve ter `NoNewPrivs` igual a 1. O conjunto limitante `CapBnd` não representa privilégios ativos. Interrompa, limpe e feche durante uma nova captura. Confirme que o filho terminou e não há conteúdo de pacotes em logs ou no SQLite.

Se a execução for negada, confira grupo e modo do arquivo. Se a abertura falhar, peça ao administrador que examine `getcap`, as políticas de segurança, a montagem `nosuid` e `NoNewPrivs` herdado pela GUI. Não eleve a GUI nem desative proteções para forçar o teste.

Para verificar uma sessão real de aproximadamente um segundo em loopback autorizado, após habilitar a captura, use o alvo separado `sonda_loopback`.

```bash
cmake --build --preset release --target sonda_loopback
./build/release/sonda_loopback --installed
```

O teste não gera tráfego. Uma sessão sem pacotes verifica apenas abertura e encerramento. Para homologar a recepção, observe tráfego conhecido. A opção `--installed` usa o caminho fixado na configuração do build. O código de saída 77 indica falta de permissão. Também é possível configurar `-DSONDA_LIVE_TEST=ON` para registrar em CTest o teste com o auxiliar do próprio build.

## Segurança e privacidade

O Sonda funciona localmente, sem cadastro, telemetria, envio automático de dados ou consulta a serviços externos. Os pacotes ficam em memória, salvo exportação manual. O arquivo exportado contém os bytes capturados sem anonimização. O banco SQLite contém somente o tema e o nome da interface escolhida em `$XDG_CONFIG_HOME/sonda/settings.sqlite3`, por padrão `~/.config/sonda/settings.sqlite3`. Se a abertura falhar, as preferências ficam temporárias.

Capture apenas em interfaces e redes autorizadas. O Sonda não injeta pacotes, descriptografa comunicações ou extrai credenciais. Pacotes e trechos copiados podem conter dados pessoais e informações confidenciais. Revise o conteúdo e as autorizações antes de compartilhá-lo.

## Limitações atuais

**Limites da captura ao vivo.** Uma sessão por vez, em Ethernet, Wi-Fi em modo normal quando exposto como Ethernet, loopback Linux e Linux SLL/SLL2. Fontes especiais ou enlaces incompatíveis ficam indisponíveis. A detecção final ocorre na ativação.

**Arquivos e fluxos.** PCAP clássico em microssegundos, com um enlace por arquivo. PCAPNG e timestamps em nanossegundos ficam fora desta versão. A exportação alcança somente registros retidos. Até 4.096 fluxos simultâneos e 4.096 IPs de destino têm detalhes acompanhados. A direção pode ser indeterminada, sobretudo com VPNs, bridges, contêineres e a interface `any`.

A classificação geográfica, a identificação de sistemas autônomos e a análise de rotas estão planejadas. A captura ao vivo depende das permissões locais e pode sofrer descartes em rajadas que excedam a capacidade do canal ou da fila.

## Roadmap

- [x] Fundação, interface gráfica e persistência local.
- [x] Motor de captura, isolamento e auditoria de segurança.
- [x] Decodificação de protocolos.
- [x] Otimização do canal IPC.
- [x] Filtros de exibição e análise de fluxos observados.
- [x] Importação e exportação de arquivos PCAP clássicos.
- [ ] Identificação geográfica de IPs, ASN e RDAP.
- [ ] Painel de soberania digital brasileira.
- [ ] Associação de conexões a processos e auditoria de aplicações.
- [ ] Análise de rotas e interconexões.
- [ ] Monitoramento BGP e RPKI.
- [ ] Relatórios técnicos e exportação de diagnósticos.
- [ ] Consolidação, segurança, empacotamento e distribuição.

O projeto está em desenvolvimento ativo. As etapas em aberto ainda não têm data de lançamento.

## Licença

O projeto é distribuído sob a licença **GNU GPL versão 3** (`GPL-3.0-only`), conforme o arquivo [LICENSE](./LICENSE).

## Autor e contato

<div align="center">
  <p><strong>Jefferson Tadeu dos Santos</strong></p>
  <a href="https://github.com/auhauhbr"><img src="https://img.shields.io/badge/GitHub-auhauhbr-181717?style=flat-square&logo=github&logoColor=white" alt="GitHub"></a>
  <a href="https://jeffersontadeu.vercel.app"><img src="https://img.shields.io/badge/Portf%C3%B3lio-online-181717?style=flat-square&logo=vercel&logoColor=white" alt="Portfólio"></a>
</div>

<p align="right">(<a href="#readme-top">voltar ao topo</a>)</p>

[gcc-url]: https://gcc.gnu.org/
[clang-url]: https://clang.llvm.org/
[cpp-url]: https://isocpp.org/
[qt-url]: https://www.qt.io/
[pcap-url]: https://www.tcpdump.org/
[cap-url]: https://sites.google.com/site/fullycapable/
[sqlite-url]: https://sqlite.org/
[cmake-url]: https://cmake.org/
[ninja-url]: https://ninja-build.org/
[gtest-url]: https://google.github.io/googletest/
[linux-url]: https://www.kernel.org/
