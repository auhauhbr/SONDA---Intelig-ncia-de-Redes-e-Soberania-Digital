# Desempenho da captura e da decodificação

Medições sintéticas da versão 0.3.0 em 17 de dezembro de 2026 em CachyOS, Linux 7.3.7-2-cachyos x86-64, Intel Core i5-13420H, 15,3 GiB de RAM, GCC 16.2.1, Qt 6.12.1 e libpcap 1.11.1. Release sem sanitizadores, três execuções consecutivas em uma sessão desktop compartilhada, sem fixar afinidade ou frequência.

## Reprodução da medição de decodificação

```bash
cmake --preset release
cmake --build --preset release
for i in 1 2 3; do
    QT_QPA_PLATFORM=offscreen ./build/release/sonda_benchmark
done
```

## Decodificação

Cada linha inclui 50.000 chamadas em um único thread e o cálculo da memória estimada do resultado. As amostras de `tests/frames.h` são construídas antes do intervalo medido. A coluna final indica a média de metadados por quadro, sem os bytes capturados, a fila ou a interface gráfica.

| Amostra | Execução 1 (pacotes/s) | Execução 2 | Execução 3 | Metadados (B) |
| --- | ---: | ---: | ---: | ---: |
| ARP | 971.567 | 998.066 | 999.587 | 1.903 |
| IPv4 e TCP com MSS | 569.791 | 569.234 | 596.373 | 3.247 |
| IPv4 e UDP | 799.525 | 798.465 | 836.062 | 2.614 |
| IPv6 e UDP | 892.119 | 893.172 | 919.862 | 2.022 |
| ICMP | 851.349 | 854.078 | 832.641 | 2.639 |
| ICMPv6 | 923.211 | 927.691 | 961.154 | 2.047 |
| Resposta DNS A | 411.424 | 404.987 | 428.814 | 4.983 |
| CNAME circular | 122.543 | 122.328 | 130.067 | 4.933 |
| VLAN e ARP | 924.160 | 939.202 | 978.614 | 2.303 |
| Mistura das nove amostras | 444.924 | 440.004 | 463.178 | 2.965 |

O ensaio de CNAME detectou 50.000 registros malformados a cada execução. Na mistura cíclica foram 5.555 por execução. O caminho de erro é mais lento. Esses resultados dependem dos tamanhos e tipos concretos das entradas.

## Fila, saturação e interface

A fila recebe um milhão de registros de 256 bytes sem decodificação, com retirada em lotes de 512. Em seguida recebe um milhão sem consumidor. A saturação reteve 4.096 registros (1.572.864 B estimados) e recusou 995.904 nas três execuções.

A janela de 1.180 × 800 recebe rajadas do auxiliar de testes com TCP, UDP, ICMP e DNS. O processo principal lê o IPC, decodifica, limita a memória e atualiza a tabela. Durante três segundos na tela Pacotes, um temporizador de 10 ms acompanha o loop de eventos. A parada sob carga mede o intervalo até a indicação de encerramento, que pode anteceder a exibição do último lote.

| Medida | Execução 1 | Execução 2 | Execução 3 |
| --- | ---: | ---: | ---: |
| Fila em milhões de registros/s | 11,98 | 11,63 | 12,73 |
| Pico de RSS após a fila (KiB) | 20.324 | 20.108 | 20.032 |
| Chamadas do temporizador | 299 | 299 | 299 |
| Maior intervalo observado (ms) | 17 | 18 | 15 |
| Parada sob carga na GUI (ms) | 13 | 13 | 105 |
| Parada sem tráfego no controlador (ms) | 22 | 22 | 22 |
| Registros removidos da tabela | 24.718 | 24.738 | 24.719 |
| Registros retidos | 10.000 | 10.000 | 10.000 |
| Tabela com metadados (B) | 31.098.202 | 31.087.526 | 31.075.689 |
| Pico de RSS do processo gráfico (KiB) | 93.424 | 92.884 | 93.520 |

A tabela permaneceu abaixo dos 32 MiB de retenção. O RSS de `getrusage(RUSAGE_SELF)` inclui Qt, bibliotecas e alocações do processo gráfico. Exclui o auxiliar e buffers do kernel. As remoções acima referem-se à retenção, sem somar perdas no IPC ou fila. A medição do temporizador não mede latência física ou do compositor.

## Validação e limites

O modo opcional `--screenshots` grava somente imagens da janela sintética no diretório corrente. Execute-o dentro de build. A inspeção incluiu temas claro e escuro, janela de erro a 960 × 640, destaque sob saturação, Wayland, X11 e escala 2× offscreen. As primeiras execuções com integração KDE excederam 55 s. Wayland e X11 concluíram com `XDG_CURRENT_DESKTOP=generic` restrito ao processo de teste. Wayland também concluiu com KDE e diretório de configuração temporário. A causa do atraso não foi isolada.

O teste de loopback com o auxiliar do build recebeu código 77 por falta de permissão. Não há medição de tráfego real desta versão, vazão do driver ou perdas do kernel.

## Auditoria do canal local na versão 0.3.1

A comparação usou o mesmo ambiente descrito acima, em Release. A referência foi o motor 0.3.0 com os novos testes e benchmark, antes de alterar o canal. Para repetir em cada compilação, execute na raiz do projeto.

```bash
for i in 1 2 3; do
    ./build/release/sonda_benchmark --ipc
    QT_QPA_PLATFORM=offscreen ./build/release/sonda_benchmark
done
```

### Capacidade e chamadas de sistema

Com a leitura pausada, envios não bloqueantes de registros de tamanho fixo em um par Unix `SOCK_SEQPACKET` retornaram `EAGAIN` ao esgotar o espaço. A tabela mostra quantos couberam, com 32 bytes extras de protocolo por registro. Os limites efetivos foram lidos com `getsockopt` e variam conforme o kernel.

| Envio efetivo (B) | Recepção efetiva (B) | 64 B | 1.500 B | 2.048 B |
| ---: | ---: | ---: | ---: | ---: |
| 212.992 | 212.992 | 278 | 93 | 49 |
| 212.992 | 2.097.152 | 278 | 93 | 49 |
| 2.097.152 | 212.992 | 2.731 | 911 | 482 |
| 2.359.296 | 212.992 | 3.072 | 1.024 | 543 |

O último valor acomodou oito lotes de 64 registros no snaplen padrão de 2.048 B. Uma rodada intermediária com o ajuste de envio e a correção de `EINTR`, ainda com uma espera por mensagem, já entregou as 15.360 observações das rajadas curtas. A simulação de um primeiro `send` interrompido mostrou uma perda na referência e entrega na segunda chamada após a correção.

Em uma execução instrumentada à parte, contadores de chamadas a `poll` e `recvmsg` no leitor registraram 23.730 consultas para 23.689 pacotes antes e 693 para 43.397 depois. A leitura em lotes reduziu as consultas por pacote de aproximadamente 1 para 0,016 sob carga. Cada mensagem ainda requer um `recvmsg` e pode ocorrer uma leitura adicional ao esvaziar o socket. O auxiliar faz um envio por pacote, além das mensagens de controle. A leitura da libpcap, a serialização, a cópia para o registro recebido e a decodificação antes de entrar na fila permanecem no caminho de processamento. O ensaio não isolou uma dessas etapas como causa de perdas na rede real.

### Rajadas com decodificação

Cada execução de `--ipc` abre dez sessões por cenário. O auxiliar de testes gera PCAP temporário de quadros UDP de 1.500 B e usa o mesmo laço de envio da captura. A aplicação não consome a fila durante cada sessão, para expor a saturação. Ao final confere os contadores e libera a fila. A tabela soma 30 sessões por linha. A taxa é a mediana de três medições de encaminhados por segundo, incluindo criação do processo e do arquivo, leitura, decodificação e encerramento. O RSS é o maior pico do processo principal até o fim do cenário.

| Registros por sessão | Motor | Observados | Encaminhados | Perdas IPC | Recusas da fila | Retidos na fila | Encaminhados/s | RSS (KiB) |
| ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 512 | Antes | 15.360 | 6.594 | 8.766 | 0 | 6.594 | 19.730 | 19.688 |
| 512 | Depois | 15.360 | 15.360 | 0 | 0 | 15.360 | 35.159 | 20.480 |
| 8.192 | Antes | 245.760 | 70.786 | 174.974 | 13.224 | 57.562 | 73.089 | 26.672 |
| 8.192 | Depois | 245.760 | 100.107 | 145.653 | 41.067 | 59.040 | 70.475 | 26.356 |

A fila atingiu 8.385.648 B nas duas versões, abaixo de 8 MiB. Em sobrecarga, a soma de perdas no IPC e na fila caiu de 188.198 para 186.720. O ganho líquido foi de 1.478 registros. A taxa mediana caiu nesse cenário e variou de 69.287 a 111.428 encaminhados/s na versão nova. Aumentar a capacidade do socket permite absorver rajadas curtas, mas não elimina os descartes se o consumidor ficar atrás do produtor.

### Parada e resposta da interface

No ensaio separado com tráfego misto e GUI offscreen durante três segundos, a mediana foi de 299 disparos do temporizador nas duas versões. O maior intervalo passou de 18 para 20 ms. O pico de RSS passou de 93.108 para 93.040 KiB. A tabela manteve 10.000 registros e chegou a 31.183.803 B após a alteração.

A parada sem tráfego teve mediana de 22 ms em ambas. Sob carga, a indicação de encerramento na GUI levou 13, 98 e 14 ms antes e 88, 36 e 101 ms depois, incluindo a atualização periódica da tela. Para separar a espera pela tela, um ensaio adicional alternou 15 sessões de cada versão com a fonte mista contínua, sem consumir a fila. A partir de 10.000 observações, mediu-se o intervalo de `stop()` até `Stopped` com relógio monotônico e consultas a cada 100 µs. A mediana passou de 2,24 para 11,14 ms e o máximo de 4,33 para 15,24 ms. Há mais mensagens pendentes para processar antes do relatório final. A parada preserva esses registros e a ordem.

O teste em `lo` com o auxiliar do build retornou 77 por permissão insuficiente. O ensaio sintético reproduziu saturação local, sem determinar a causa dos 74 descartes observados em `wlan0`. Para homologar, use os dois binários da mesma versão em instalação autorizada. Repita sessões de duração e carga comparáveis com os limites padrão, registre separadamente IPC, fila, sistema e retenção após o último lote e verifique a parada e o reinício. Não é necessário salvar conteúdo dos pacotes.

## Comparação de 0.3.1 e 0.4.0

Três repetições por versão no mesmo ambiente de desenvolvimento (CachyOS, Intel Core i5-13420H, GCC 16.2.1, Qt 6.12.1, libpcap 1.11.1). A base foi o commit `ada2424`. Em Release, cada repetição executou `sonda_benchmark --ipc` e em seguida `QT_QPA_PLATFORM=offscreen ./build/release/sonda_benchmark`. A carga é sintética, sem captura de rede real. As contagens são somas das três repetições. Taxas e tempos de parada são medianas.

| Indicador | 0.3.1 | 0.4.0 |
|---|---:|---:|
| Rajadas de 512, encaminhados de 15.360 | 15.360 | 15.360 |
| Taxa em rajadas (pacotes/s) | 45.419 | 45.511 |
| Saturação de 8.192, encaminhados de 245.760 | 113.380 | 139.439 |
| Perdas no IPC em saturação | 132.380 | 106.321 |
| Recusas da fila em saturação | 54.340 | 80.609 |
| Retidos ao drenar a fila em saturação | 59.040 | 58.830 |
| Taxa em saturação (pacotes/s) | 123.968 | 138.461 |
| Pico da fila (bytes) | 8.385.648 | 8.387.197 |
| Pico de RSS do processo leitor (KiB) | 29.276 | 29.196 |
| Pico de RSS no ensaio gráfico (KiB) | 99.144 | 100.228 |
| Maior intervalo do temporizador gráfico (ms) | 17 | 19 |
| Parada sob carga na GUI (ms) | 74 | 100 |
| Parada ociosa (ms) | 23 | 22 |

No ensaio de IPC, o consumidor só drena a fila ao final de cada sessão. Com a fila saturada, mais entregas pelo canal aumentaram também as recusas da fila. A análise de fluxos precede essa recusa. O limite de 8 MiB comportou ligeiramente menos registros na versão nova. A tabela do ensaio gráfico reteve 10.000 registros em cada execução. A parada sob carga variou de 31 a 104 ms na base e de 70 a 107 ms na versão nova. O escalonamento e a carga concorrente influenciam os resultados. Estes ensaios não medem o pior caso de cardinalidade dos fluxos ou de complexidade dos filtros.

## Homologação da versão 0.4.1

Ensaio local em Release, com Qt 6.12.1 em modo `offscreen`, Linux 7.3.9-1-cachyos e Intel Core i5-13420H. Um PCAP sintético continha 200.000 quadros Ethernet de 1.024 bytes, IPv4 e UDP, alternando 4.096 pares de destino e porta. A tela Conexões permaneceu aberta durante a leitura. Os limites configurados foram 100.000 registros e 128 MiB.

A importação até a liberação da exportação levou 3,97 s. O maior intervalo entre eventos de um temporizador de 10 ms durante essa observação foi 71 ms. O pico de RSS do processo de ensaio, incluindo Qt e a preparação das amostras, foi 210.048 KiB. A tabela reteve 35.320 registros (134.216.000 bytes estimados) e removeu 164.680. A análise preservou os 200.000 registros e 204.800.000 bytes originais nos 4.096 fluxos.

Para medir a filtragem, o ensaio combinou 35 condições `ip.addr == 172.16.N.0/24` com `||`, variando N de 0 a 34. Nenhum endereço pertencia a esses prefixos, o que exigiu avaliar todas as condições. Em três aplicações sobre os mesmos 35.320 registros, intercaladas com filtros simples, a mediana caiu de 107,3 ms para 39,5 ms após reaproveitar as conversões de IP dentro de cada avaliação. A medição vai do clique em **Aplicar** até o retorno do manipulador, sem incluir a repintura. A varredura inicial ainda é síncrona.

Em novas leituras, o cancelamento até a liberação da exportação levou 42 ms e o fechamento da janela durante a importação levou 78 ms. Cancelar uma exportação levou 48 ms até a confirmação, sem publicar arquivo. Em ensaio separado de substituição com 50.000 quadros de entrada, fechar a janela durante a escrita levou 135 ms e preservou o destino original. Esses tempos incluem a atualização periódica da janela. São observações pontuais com armazenamento local, sujeitas à carga do sistema e à latência do disco.
