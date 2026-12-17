# Desempenho do motor de protocolos

Medições sintéticas de 17 de dezembro de 2026 em CachyOS, Linux 7.3.7-2-cachyos x86-64, Intel Core i5-13420H, 15,3 GiB de RAM, GCC 16.2.1, Qt 6.12.1 e libpcap 1.11.1. Release sem sanitizadores, três execuções consecutivas em uma sessão desktop compartilhada, sem fixar afinidade ou frequência.

## Reprodução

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
