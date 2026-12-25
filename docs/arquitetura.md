# Arquitetura do Sonda

## Responsabilidades e dependências

| Alvo | Diretório | Responsabilidade |
| --- | --- | --- |
| `sonda` | `src/app` | Inicializa o Qt, resolve o caminho XDG e conecta os serviços à janela. |
| `sonda_core` | `src/core` | Define tipos C++ de configuração e interface de rede, sem dependências de GUI. |
| `sonda_capture` | `src/capture` | Descoberta, fontes libpcap, protocolo local, estatísticas e fila limitada. |
| `sonda_session` | `src/capture` | Supervisiona o filho, coordena leitura local, decodificação, agregação e exportação. |
| `sonda_analysis` | `src/analysis` | Compila filtros e agrupa fluxos bidirecionais sem Qt. |
| `sonda_protocols` | `src/protocols` | Lê os cabeçalhos e produz metadados independentes de Qt e do auxiliar. |
| `sonda_storage` | `src/storage` | Inicializa o SQLite, verifica a versão e lê ou grava preferências. |
| `sonda_sovereignty` | `src/sovereignty` | Define o modelo de procedência de dados para uso futuro. |
| `sonda-capture` | `src/helper` | Valida o canal, abre a fonte ao vivo, reduz privilégios e atende uma sessão. |
| `sonda_ui` | `src/ui` e `resources` | Apresenta os estados do aplicativo com Qt Widgets, temas e ícones incorporados. |

O executável é o ponto de composição. A janela recebe preferências, funções de descoberta e gravação, versões e o caminho do auxiliar em `WindowServices`. O controlador `CaptureSession` pertence à janela e não depende de Qt. Essa fronteira permite testar falhas e mudanças na lista sem acessar a rede ou o banco real. A janela não inclui cabeçalhos da libpcap ou do SQLite.

Os widgets pertencem à árvore de objetos do Qt. O armazenamento permanece vivo durante toda a execução da janela. Ponteiros inteligentes com destruidores específicos liberam listas da libpcap, conexões e instruções do SQLite até quando uma exceção interrompe a operação.

## Descoberta de interfaces

A abertura da janela e a atualização manual fazem uma consulta síncrona a `pcap_findalldevs`. Cada registro é copiado antes de liberar a lista. O sinalizador `PCAP_IF_LOOPBACK` identifica loopback independentemente do nome do dispositivo. A conversão com `inet_ntop` considera somente IPv4 e IPv6, ignora ponteiros nulos e remove endereços repetidos por família.

A seleção acompanha o nome original, pois a ordem da lista pode mudar. O foco do teclado não constitui uma escolha. Uma atualização bloqueia sinais de seleção durante a reconstrução da tabela. Se o nome salvo desaparecer, a preferência continua disponível para uma eventual reconexão. Uma lista vazia é distinta de uma falha de consulta. Em caso de falha, a janela remove resultados antigos, mostra o erro e permite nova tentativa.

A classificação combina sinalizadores da libpcap, índice de interface, tipo ARP e presença de `device`, `wireless`, `phy80211`, `bridge` e `brport` no sysfs. Indícios de contêineres combinam topologia virtual e convenções de nome. Uma ponte com nome genérico permanece classificada como bridge. Nomes sem evidência suficiente permanecem não classificados. A lista não garante permissão de captura.

## Sessão, privilégios e interrupção

A GUI chama `start`, `stop`, `snapshot`, `take` e `clear` no thread de controle. `start` valida a configuração e inicia uma `std::jthread`. Essa thread cria o canal, inicia o filho com `posix_spawn` por caminho absoluto, lê mensagens e publica estatísticas e registros sob mutex. O ambiente do filho é vazio, sem shell, argumentos de configuração, porta de rede ou serviço persistente. O descritor 0 recebe uma ponta do par local. As saídas 1 e 2 vão para `/dev/null`. Os descritores a partir de 3 são fechados no lançamento. A publicação do estado inicial e a criação da thread ocorrem sob o mesmo mutex para evitar perder uma parada imediata.

| Estado | Transições e efeitos |
| --- | --- |
| `Idle` | Aguarda seleção explícita. Iniciar leva a `Starting`. |
| `Starting` | Configuração enviada ao filho. Ativação confirmada leva a `Running`. Interrupção antecipada leva a `Stopping`. |
| `Running` | Uma fonte, uma sessão. Seleção de interface e ajustes bloqueados. Interromper leva a `Stopping`. Fim do arquivo PCAP pode levar diretamente a `Stopped`. |
| `Stopping` | Solicitação de parada enviada uma vez. Aguarda relatório final e coleta do processo filho. |
| `Stopped` | Preserva o último resultado. A limpeza explícita retorna a `Idle`. |
| `Error` | Falha de configuração, ativação, protocolo, leitura ou processo. O diagnóstico aparece na janela. |

Em estados terminais, uma sessão sem pacotes pode ser reiniciada imediatamente. Quando há registros ou contagens anteriores, o usuário deve limpar a sessão primeiro. O fechamento da janela solicita interrupção assíncrona. O destrutor também solicita parada e aguarda a thread. O controlador espera até 5 segundos por ativação ou novos relatórios e até 1,5 segundo após enviar a parada. Após o relatório final, aguarda até 750 ms por saída normal. Em falha, o proprietário do processo encerra e recolhe o filho com `waitpid`. Além do fechamento do canal, o auxiliar configura [PR_SET_PDEATHSIG](https://man7.org/linux/man-pages/man2/PR_SET_PDEATHSIG.2const.html) com `SIGKILL` após o exec e novamente depois da redução de privilégios. A morte da thread que criou o filho encerra o auxiliar mesmo com uma cópia do socket ainda aberta. Em cada registro o filho confere o PID do pai depois de armar o sinal, cobrindo a morte do pai durante a inicialização.

### Fronteira de privilégio

Antes de iniciar o Qt, a GUI recusa root e divergência de UID ou GID real e efetivo. A comparação anterior de todos os conjuntos com um objeto vazio também rejeitava um conjunto herdável isolado. Agora, se somente o conjunto herdável tiver bits, a GUI tenta esvaziá-lo no próprio processo. Qualquer falha, capability permitida ou efetiva causa recusa. A GUI relê os conjuntos e exige que estejam vazios. Pela [semântica do Linux](https://man7.org/linux/man-pages/man7/capabilities.7.html), capabilities ambientes são subconjunto das permitidas e herdáveis. O conjunto limitante não concede privilégios por si. A GUI não ativa `no_new_privs` antes de executar o auxiliar, pois isso impediria sua elevação controlada.

A GUI resolve o auxiliar a partir do diretório real da aplicação e do caminho relativo definido pelo CMake. O build reproduz a instalação em `bin` e `libexec/sonda`. O programa ignora o PATH, o diretório de trabalho e eventuais cópias ao lado da GUI. O diagnóstico `--verificar-auxiliar` compartilha essa função.

O auxiliar rejeita root, divergência de UID ou GID real e efetivo e argumentos adicionais. Exige socket Unix anônimo de mensagens sequenciadas com `SO_PEERCRED` do pai e mesmo UID. Essa verificação vincula a sessão ao criador do canal, sem autenticar o software do pai. O grupo de execução continua sendo a fronteira de autorização. O processo redireciona as saídas, fecha os descritores excedentes com `close_range`, muda para `/`, limpa o ambiente, ativa `PR_SET_NO_NEW_PRIVS` e desabilita dumps.

Com capabilities, exige exclusivamente `CAP_NET_RAW` efetiva e permitida, sem conjunto herdável, e `AT_SECURE` ativo. Exige caminho absoluto de instalação com ancestrais de root, sem links ou escrita de grupo e outros. Confere proprietário root, GID diferente de zero, modo 0750, único link, dispositivo e inode contra `/proc/self/exe`. O administrador confere qual é o grupo. Sem capabilities, o build pode testar o protocolo e relatar a recusa da libpcap.

O auxiliar usa código interno ligado estaticamente e bibliotecas de sistema, sem Qt ou mecanismos próprios de plugin. A ligação usa PIE, RELRO, resolução imediata e pilha sem execução. O [carregador dinâmico](https://man7.org/linux/man-pages/man8/ld.so.8.html) executa antes de `main`. No modo seguro restringe variáveis como `LD_PRELOAD` e `LD_LIBRARY_PATH`. Limpar o ambiente dentro do auxiliar não protege essa fase anterior. Por isso a GUI passa ambiente vazio e a instalação exige a auditoria do carregador, das bibliotecas e de seus caminhos antes da concessão.

O auxiliar valida o nome da interface novamente, aceita `any` ou interfaces de rede com índice válido e tipo Ethernet ou loopback, e rejeita fontes especiais. Nomes têm de 1 a 15 caracteres ASCII entre letras, dígitos, ponto, hífen e sublinhado. Os nomes `.` e `..` são proibidos. Certos nomes válidos no Linux ficam fora desse subconjunto.

`PacketSource::live` usa `pcap_create`, configura snaplen, buffer, timeout e promiscuidade desativada, depois chama `pcap_activate`. Retornos não nulos na ativação interrompem a sessão, inclusive advertências. A fonte precisa oferecer leitura não bloqueante e descritor selecionável. Aceitam-se `DLT_EN10MB`, `DLT_LINUX_SLL` e `DLT_LINUX_SLL2`. Wi-Fi em modo normal pode ser apresentado como Ethernet. O campo de interface identifica a fonte selecionada, inclusive `any`, sem deduzir a interface física de cada quadro.

A abertura do socket [AF_PACKET](https://man7.org/linux/man-pages/man7/packet.7.html) requer `CAP_NET_RAW`. Essa capability também permite operações além da observação passiva. Por isso o [procedimento de instalação](../README.md#instalação-e-permissões) restringe a execução ao grupo autorizado e protege o binário contra escrita. O grupo não constitui uma lista de controle por interface. A responsabilidade por selecionar apenas fontes autorizadas permanece com o operador. O auxiliar não solicita [CAP_NET_ADMIN](https://man7.org/linux/man-pages/man7/capabilities.7.html). Depois da ativação, esvazia e relê os conjuntos efetivo, permitido e herdável com libcap, o que também elimina capabilities ambientes, e reaplica a restrição de dumps antes de confirmar a sessão. Se essa redução falhar, encerra a operação.

### Leitura e parada

O auxiliar usa `poll` no canal e no descritor da libpcap com espera de até 50 ms quando ocioso. O controle tem prioridade, com nova verificação a cada lote de até 64 leituras não bloqueantes. A cada amostra verifica se o índice do dispositivo mudou. Falhas no descritor e na leitura interrompem a sessão. A [documentação de pcap_breakloop](https://www.tcpdump.org/manpages/pcap_breakloop.3pcap.html) limita as garantias de despertar conforme plataforma e fonte. O timeout de agregação da libpcap pode não expirar sem pacotes. A parada usa o próprio canal de controle, sem depender de tráfego, sinais ou desse timeout.

## Protocolo local v1

Um par anônimo `AF_UNIX/SOCK_SEQPACKET` preserva a fronteira de cada mensagem. Inteiros sem sinal usam ordem de rede. O cabeçalho de 8 bytes contém dois bytes ASCII `SD`, versão de um byte igual a 1, tipo de um byte e comprimento do corpo em 32 bits. O limite é 65.567 bytes por mensagem, incluindo cabeçalho. O auxiliar aceita apenas comandos de até 35 bytes em área fixa e confere a direção antes da decodificação. Ambos usam `recvmsg` e rejeitam `MSG_TRUNC` e `MSG_CTRUNC`, inclusive tentativas de transferir descritores. O tamanho declarado deve coincidir exatamente com o datagrama recebido.

| Tipo | Direção | Corpo na ordem de transmissão |
| --- | --- | --- |
| 1 · início | GUI → auxiliar | Snaplen, buffer em bytes e timeout em ms (3 × u32), seguidos pelo nome sem terminador. |
| 2 · parar | GUI → auxiliar | Vazio. |
| 3 · ativado | Auxiliar → GUI | DLT e snaplen efetivo (2 × u32). |
| 4 · pacote | Auxiliar → GUI | Sequência e microssegundos desde a época Unix (2 × u64), comprimento original e capturado (2 × u32), seguidos dos bytes capturados. |
| 5 · amostra | Auxiliar → GUI | Pacotes, bytes capturados, bytes originais, perdas no canal e duração em microssegundos (5 × u64). Quando disponível, segue `ps_drop` (u32). |
| 6 · fim | Auxiliar → GUI | Mesmo formato da amostra, com os totais finais. |
| 7 · erro | Auxiliar → GUI | Diagnóstico de 1 a 512 bytes sem caracteres de controle ASCII. |

O primeiro comando deve ser início. Depois, o único comando permitido é parar. A confirmação precede qualquer pacote ou relatório. Cada canal corresponde a uma sessão. O receptor associa o identificador local, o nome e o enlace aos pacotes. Valida sequência crescente, comprimentos, limites de snaplen, totais monotônicos e correspondência entre entregas e perdas. Os bytes excedentes de cada amostra devem caber na quantidade de registros perdidos, respeitando o snaplen e o tamanho original de 32 bits. Versão desconhecida, truncamento, tipo indevido, fechamento inesperado e diagnósticos de falha encerram a sessão. Não há comandos para executar programas, abrir arquivos ou transmitir pacotes de rede.

## Decodificação sem privilégios

O auxiliar transmite apenas o protocolo local v1. O alvo `sonda-capture` não liga o motor de protocolos. A thread leitora valida o registro IPC, associa o enlace e chama `CapturedPacket::interpret` antes de adquirir o mutex de publicação. Cada registro recebe uma interpretação imutável compartilhada. Os campos guardam intervalos e textos próprios, sem ponteiros para o buffer da libpcap.

A tabela usa o resumo e só constrói itens gráficos da árvore para o pacote selecionado. A seleção acompanha o registro na remoção de linhas anteriores. Quando o pacote sai da retenção, a árvore e o hexadecimal são limpos. O destaque calcula apenas as linhas visíveis. A [referência de protocolos](protocolos.md) detalha estados, campos, limites e testes.

A sessão também oferece `openFile` para leitura incremental no processo comum. Tanto os registros do IPC quanto os do arquivo alimentam os fluxos antes da fila. Os filtros operam apenas no índice de exibição. Consulte [Filtros, fluxos e arquivos PCAP](analise.md) para conhecer as regras de cobertura, expiração, cancelamento e exportação.

## Memória, descarte e estatísticas

| Limite | Padrão | Faixa |
| --- | --- | --- |
| Snaplen | 2.048 B | 64 a 65.535 B |
| Buffer solicitado à libpcap | 4 MiB | 1 a 32 MiB |
| Timeout solicitado | 100 ms | 10 a 1.000 ms |
| Fila de entrada | 4.096 registros e 8 MiB | Fixo, vale o primeiro limite atingido |
| Tabela | 10.000 registros e 32 MiB | 1 a 100.000 registros e 1 a 128 MiB |

O registro contém sequência, sessão, fonte, timestamp, enlace, comprimento original e uma cópia própria dos bytes. A quantidade de bytes define o comprimento capturado. O código valida os limites antes de copiar. Quando o comprimento original é maior, o visualizador marca truncamento e exibe somente os bytes disponíveis.

Antes de iniciar o auxiliar, a sessão solicita 1.152 KiB de `SO_SNDBUF` na ponta que enviará os pacotes, se o valor efetivo estiver abaixo de 2.304 KiB. O Linux contabiliza o dobro do pedido e pode limitá-lo. A captura mantém o padrão se a chamada falhar. Esse orçamento do kernel é separado do buffer da libpcap e da fila de entrada. No Linux, `SO_RCVBUF` não regula o fluxo neste tipo de socket. Consulte [unix(7)](https://man7.org/linux/man-pages/man7/unix.7.html) e [socket(7)](https://man7.org/linux/man-pages/man7/socket.7.html).

Cada envio transporta um registro. A thread leitora faz até 64 leituras não bloqueantes por consulta a `poll`, verifica a parada e o prazo antes de cada uma e volta a esperar quando o canal esvazia. O fim do canal sem relatório final continua sendo erro. O envio interrompido antes da transmissão (`EINTR`) é repetido. Somente a recusa temporária do envio de dados por falta de espaço (`EAGAIN` ou `EWOULDBLOCK`) incrementa a perda no IPC. Consulte [send(2)](https://man7.org/linux/man-pages/man2/send.2.html).

O auxiliar contabiliza cada registro lido da libpcap, mesmo que a aplicação não consiga retê-lo. O envio de pacotes é não bloqueante. Canal saturado descarta o registro novo. Mensagens de controle e relatórios têm espera limitada a aproximadamente 500 ms. A fila no processo principal também recusa o mais novo ao atingir um dos limites. A GUI retira até 1.024 registros a cada 100 ms e atualiza o modelo por intervalos. Na tabela, remove os registros mais antigos para receber os recentes. A limpeza descarta os dados restantes por ação do usuário.

- **Sistema** mostra o último `ps_drop` de 32 bits disponível em `pcap_stats`. A semântica depende do sistema e o contador pode dar a volta. Uma falha de consulta aparece como indisponível.
- **Internos** soma perdas no transporte, recusas da fila e remoções por retenção. A tela de captura discrimina as três parcelas. A remoção por retenção pode atingir registros já inspecionados.
- **Volumes** somam `caplen` e `len` separadamente. Entre relatórios, os totais incluem as entregas já observadas. As lacunas na sequência revelam perdas no canal. Os bytes dessas lacunas só entram na próxima amostra do auxiliar. Falhas abruptas podem deixar o último intervalo incompleto.
- **Taxas** usam diferenças dos totais por tempo monotônico entre relatórios, emitidos aproximadamente a cada 250 ms e ao fim. A transferência usa bytes capturados. O gráfico preserva até 30 segundos e no máximo 300 amostras. Taxas instantâneas ficam indisponíveis após a parada.
- **Memória estimada** considera o tamanho do registro, capacidades do vetor e do nome, objeto decodificado, vetores de camadas e campos, textos e estimativa de controle do ponteiro compartilhado. É uma estimativa conservadora dos registros, separada do RSS. Alocador, metadados dos contêineres, lote transitório, visualizador hexadecimal, Qt, buffers do kernel e libpcap não entram nessa soma.

Ao encerrar normalmente, antes da limpeza e fora da transferência de um lote, as contagens devem satisfazer as duas relações.

- Observados pela libpcap = encaminhados pelo auxiliar + perdas no IPC.
- Encaminhados = recusados pela fila + aguardando na fila + removidos por retenção + disponíveis na tabela.

Após o último lote, a parcela aguardando na fila é zero. O contador do sistema fica fora dessas somas. As perdas internas medem lacunas no registro local do tráfego e não permitem concluir que houve perda de pacotes na conexão de Internet.

## Preferências e esquema

Como o único conteúdo persistente automático é configuração, o aplicativo usa `QStandardPaths::AppConfigLocation` e não precisa de um diretório separado para dados de tráfego.

- O esquema inicial é criado em transação. `PRAGMA user_version` passa de 0 para 1 após a criação da tabela. Uma versão desconhecida interrompe a abertura sem recriar o banco.
- A tabela `settings` aceita uma única linha com `id = 1`, `theme` igual a `dark` ou `light` e `interface_name` opcional. Banco sem linha significa tema escuro e nenhuma seleção.
- Cada alteração explícita substitui a linha em uma única instrução parametrizada. A espera por bloqueio é limitada a 500 ms. Falhas de gravação deixam um aviso visível e a próxima alteração tenta salvar novamente.
- Em caso de falha na inicialização, a janela usa preferências temporárias. Antes de investigar um arquivo corrompido ou de versão incompatível, feche a aplicação e preserve uma cópia do banco.

## Soberania digital

`ResourceProfile` reúne cinco observações independentes. Cada `Finding<T>` pode conter um valor de tipo `T`, `Unknown` (nenhuma informação disponível, estado inicial) ou `Indeterminate` (evidências insuficientes ou conflitantes).

| Campo | Interpretação prevista |
| --- | --- |
| `estimatedIpCountry` | País estimado para o IP. Não comprova a localização física do equipamento. |
| `asn` | Número de sistema autônomo de 32 bits associado ao recurso pela fonte. |
| `resourceHolder` | Organização titular do recurso de rede. |
| `registrationCountry` | País de registro dessa organização. |
| `corporateController` | Controlador empresarial, quando houver evidência verificável. |

Cada observação tem metadados opcionais próprios. `source` identifica a fonte, `updated` registra o dia de atualização em `std::chrono::sys_days` e `confidence` expressa confiança baixa, média ou alta na evidência. A ausência de avaliação permanece explícita. O grau de confiança não é uma nota de risco. Nenhum campo é deduzido da nacionalidade de outro.

Esta versão mantém o modelo apenas em código e testes. Não há consultas externas, base de geolocalização, persistência dessas observações ou cálculo de pontuação.

## Validação de desenvolvimento

A suíte usa arquivos PCAP sintéticos temporários e um auxiliar separado, `sonda_fixture`, sem instalação ou capabilities. A leitura offline usa `pcap_fopen_offline`. O teste de integração percorre leitura, serialização, processo, fila e modelo gráfico. Os casos de ociosidade, sobrecarga, erro e falha do processo usam o mesmo protocolo sem depender de uma interface real.

Os presets geram `compile_commands.json`. Para evitar opções específicas do GCC nos parâmetros do Qt, use o banco de compilação do Clang para análise estática. ASan e UBSan compartilham um build. O TSan usa outro.

```bash
cmake -S . -B build/sanitize -G Ninja -DCMAKE_BUILD_TYPE=Debug -DCMAKE_CXX_COMPILER=clang++ -DSONDA_SANITIZERS=ON
cmake --build build/sanitize
ctest --test-dir build/sanitize --output-on-failure

cmake -S . -B build/tsan -G Ninja -DCMAKE_BUILD_TYPE=Debug -DCMAKE_CXX_COMPILER=clang++ -DSONDA_TSAN=ON
cmake --build build/tsan
ctest --test-dir build/tsan --output-on-failure

find src tests benchmarks \( -name '*.h' -o -name '*.cpp' \) -print0 | xargs -0 clang-format --dry-run -Werror
find src tests benchmarks -name '*.cpp' ! -name fuzz_decoder.cpp -print0 | xargs -0 -n1 clang-tidy -p build/sanitize --warnings-as-errors='*'
```

No build TSan, somente os testes gráficos do CTest recebem `QT_NO_GUI_THREADPOOL=1`. Com Qt 6.12.1 do sistema sem instrumentação, o redimensionamento paralelo de ícones gerou alertas de memória e de thread, reproduzidos também em um programa independente que executa `QIcon::pixmap(34, 34)` sobre o PNG. A variável mantém esse trabalho gráfico em modo sequencial. Não há supressão de relatórios. Leitura, captura e exportação continuam concorrentes. Essa validação não cobre o paralelismo interno do Qt. Para comparar com o comportamento padrão, execute `env -u QT_NO_GUI_THREADPOOL build/tsan/sonda_window_tests --gtest_filter=Window.UsesOfficialIconInWindowAndToolbar` diretamente. O executável da aplicação não recebe essa alteração.

Para analisar o alvo de fuzzing, configure o [build instrumentado](protocolos.md#fuzzing-reproduzível) e execute `clang-tidy -p build/fuzz tests/fuzz_decoder.cpp` na raiz.

A validação de loopback é opcional e separada da suíte offline. Consulte o [README](../README.md#desempenho-e-testes) e as [medições de desempenho](desempenho.md).
