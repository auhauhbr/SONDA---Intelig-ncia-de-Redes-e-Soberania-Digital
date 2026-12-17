# Sonda

Analisador de tráfego de rede de código aberto para Linux. O Sonda permite observar localmente como os dados circulam e busca tornar a infraestrutura da Internet mais transparente para quem a utiliza.

**Fase 3.1 · versão 0.3.1** — Captura passiva com libpcap, estatísticas de sessão e decodificação local de protocolos em Qt 6 Widgets. Use apenas interfaces e redes em que tenha autorização para capturar tráfego.

## Primeiros passos

1. Abra o Sonda como usuário comum. A aplicação lista as interfaces sem iniciar uma captura. Use **Atualizar** ou **F5** na visão geral para refazer a consulta.
2. Escolha a interface pela tabela ou pelo seletor superior. Confira o identificador técnico. A fonte `any` pode incluir múltiplas interfaces e registrar o mesmo tráfego mais de uma vez.
3. Em **Captura**, ajuste o tamanho máximo por pacote, buffer, timeout e limites de retenção. Os ajustes valem para a próxima sessão. Para capturar ao vivo, o auxiliar precisa de [permissão de captura](#habilitar-a-captura-no-linux).
4. Clique em **Iniciar captura**. Observe taxas, volumes e descartes na visão geral ou no painel detalhado. O gráfico mantém até 30 segundos de amostras. Um travessão indica informação indisponível.
5. Em **Pacotes**, selecione uma linha. A tabela mostra os endereços, protocolo, comprimento capturado e resumo. Expanda as camadas e selecione um campo para destacar o intervalo no hexadecimal e no ASCII. Ctrl+C copia a linha na tabela ou o valor na árvore. O menu de contexto permite copiar uma célula. É possível redimensionar os painéis e colunas, selecionar trechos e copiar manualmente com Ctrl+C. Tenha cuidado com o histórico da área de transferência.
6. Clique em **Interromper**. Os registros retidos ficam disponíveis para inspeção. Se houver dados, use **Limpar sessão** em **Captura** antes de iniciar outra. Fechar a aplicação também encerra a captura.

**Configurações** alterna entre os temas escuro e claro. **Sobre** apresenta o projeto e a licença. A visão geral identifica as versões do sistema e das bibliotecas. A classificação das interfaces usa libpcap e sysfs. A associação a contêineres é uma estimativa sinalizada. Descrições conhecidas aparecem em português e identificadores técnicos são preservados.

## Protocolos disponíveis

A [referência de decodificação](docs/protocolos.md) cobre Ethernet II, VLANs, Linux SLL/SLL2, loopback, ARP, IPv4, IPv6, TCP, UDP, ICMP, ICMPv6 e DNS. O inspetor diferencia registros decodificados, parciais, truncados, malformados e não suportados. Comprimentos originais e capturados permanecem acessíveis. Não há remontagem, descriptografia, consulta DNS externa ou validação matemática de checksums.

## Privacidade e soberania digital

O Sonda funciona localmente, sem cadastro, telemetria, envio automático de dados ou consulta a serviços externos. Os pacotes ficam em memória. O banco SQLite contém somente o tema e o nome da interface escolhida em `$XDG_CONFIG_HOME/sonda/settings.sqlite3`, por padrão `~/.config/sonda/settings.sqlite3`. Se a abertura falhar, as preferências ficam temporárias.

Localização estimada de um IP, titularidade do recurso, país de registro e controle empresarial são informações independentes. O [modelo de soberania](docs/arquitetura.md#soberania-digital) prevê fontes, datas e graus de confiança. A tela continua sem dados. O programa não atribui risco por nacionalidade.

## Compilação e execução

São necessários Linux 5.9 ou superior com glibc 2.34 ou superior, compilador C++23, CMake 3.22 ou superior, Ninja, pkg-config, Qt 6.4 ou superior (Widgets e SVG), libpcap com suporte a SLL2, libcap e SQLite 3. Os testes usam GoogleTest e CTest. No CachyOS e no Arch Linux, instale as dependências pelo gerenciador do sistema.

```bash
sudo pacman -S --needed gcc cmake ninja pkgconf qt6-base qt6-svg libpcap libcap sqlite gtest
```

Na raiz do projeto, execute o preset desejado.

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

## Habilitar a captura no Linux

A GUI recusa root, identidades real e efetiva diferentes e capabilities adicionais. No Linux, a abertura de [AF_PACKET](https://man7.org/linux/man-pages/man7/packet.7.html) requer `CAP_NET_RAW` no namespace que governa a rede. É a única capability prevista. O Sonda mantém a promiscuidade desativada, sem configurar modo monitor ou alterar interfaces. Nunca conceda `CAP_NET_ADMIN`, setuid ou capabilities à GUI. Políticas locais podem impedir a abertura mesmo com a capability correta.

### Conferir a instalação sem privilégios

Com o preset Release e o prefixo de compilação padrão `/usr/local`, valide o layout em um diretório temporário. O diagnóstico informa o caminho resolvido e confere a execução pela conta atual, sem iniciar o auxiliar, abrir interface ou criar banco. Ele não certifica a segurança da instalação.

```bash
stage=$(mktemp -d)
cmake --install build/release --prefix "$stage"
"$stage/bin/sonda" --verificar-auxiliar
stat -c '%a %U:%G %n' "$stage/bin/sonda" "$stage/libexec/sonda/sonda-capture"
```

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

## Testes e desempenho

A suíte padrão funciona offline com arquivos PCAP sintéticos temporários, um auxiliar de testes separado e o plugin Qt `offscreen`. O auxiliar instalado não aceita caminhos de arquivo. Para verificar uma sessão real de aproximadamente um segundo em loopback autorizado, após habilitar a captura, execute separadamente:

```bash
cmake --build --preset release --target sonda_loopback
./build/release/sonda_loopback --installed
```

O teste não gera tráfego. Uma sessão sem pacotes verifica apenas abertura e encerramento. Para homologar a recepção, observe tráfego conhecido. A opção `--installed` usa o caminho fixado na configuração do build. O código de saída 77 indica falta de permissão. Também é possível configurar `-DSONDA_LIVE_TEST=ON` para registrar em CTest o teste com o auxiliar do próprio build.

Para medir as rajadas sintéticas no canal de captura, execute `./build/release/sonda_benchmark --ipc`. Para medir a decodificação e a resposta da interface, execute `QT_QPA_PLATFORM=offscreen ./build/release/sonda_benchmark`. Consulte [método e resultados](docs/desempenho.md) e [arquitetura, protocolo e sanitizadores](docs/arquitetura.md).

## Roadmap e limitações

- **Disponível** — descoberta de interfaces, preferências, uma sessão de captura, painel de atividade, decodificação e inspeção de campos e bytes dos registros retidos.
- **Enlaces ao vivo** — Ethernet, Wi-Fi em modo normal quando exposto como Ethernet, loopback Linux e Linux SLL/SLL2. Fontes especiais ou enlaces incompatíveis ficam indisponíveis. A detecção final ocorre na ativação.
- **Etapas posteriores** — conexões, rotas, classificação de infraestrutura, soberania e relatórios. Importação e exportação pela interface ainda não estão disponíveis.

Distribuído sob a [Licença Pública Geral GNU, versão 3](LICENSE) (`GPL-3.0-only`).
