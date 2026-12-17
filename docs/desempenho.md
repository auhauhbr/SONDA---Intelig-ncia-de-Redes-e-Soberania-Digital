# Desempenho da captura sintética

Medições locais de 17 de dezembro de 2026 no CachyOS, Linux 7.3.7-2-cachyos x86-64, Intel Core i5-13420H, 15,3 GiB de RAM disponíveis ao sistema, GCC 16.2.1, Qt 6.12.1 e libpcap 1.11.1. Compilação Release sem sanitizadores. Os processos compartilharam o computador com a sessão desktop, sem afinidade de CPU ou frequência fixada.

## Reprodução

```bash
cmake --preset release
cmake --build --preset release
for i in 1 2 3; do
    QT_QPA_PLATFORM=offscreen ./build/release/sonda_benchmark
done
```

O primeiro ensaio enfileira um milhão de registros com 256 bytes sintéticos, retirando lotes de 512. Mede somente a fila e suas cópias em memória. Em seguida, esvazia a fila e tenta inserir um milhão de registros sem consumidor. O segundo ensaio abre uma janela de 1.180 × 800 com um auxiliar de testes que envia registros de 64 bytes capturados e 80 originais em rajadas, sem acessar a rede. O painel de pacotes fica visível por três segundos. Um temporizador de 10 ms mede o intervalo entre chamadas do loop gráfico.

| Medida | Execução 1 | Execução 2 | Execução 3 |
| --- | ---: | ---: | ---: |
| Fila em milhões de registros/s | 13,05 | 28,48 | 13,08 |
| Pico de RSS após ensaio da fila (KiB) | 19.412 | 19.524 | 19.512 |
| Chamadas do temporizador | 299 | 299 | 299 |
| Maior intervalo observado (ms) | 14 | 11 | 15 |
| Parada sob carga até a indicação na GUI (ms) | 88 | 84 | 62 |
| Parada do controlador sem tráfego (ms) | 22 | 22 | 22 |
| Registros removidos da tabela por retenção | 26.122 | 26.123 | 26.121 |
| Pico de RSS do processo gráfico (KiB) | 57.748 | 57.808 | 57.576 |

Nas três execuções, a fila sem consumidor reteve 4.096 registros, estimados em 1.474.560 bytes, e recusou 995.904. A tabela terminou com 10.000 registros, estimados em 1.680.000 bytes. O RSS vem de `getrusage(RUSAGE_SELF)`, inclui as bibliotecas carregadas no processo e exclui o auxiliar e a memória do kernel. A indicação de encerramento pode preceder a exibição dos últimos lotes pendentes.

A diferença entre execuções da fila recomenda cautela ao comparar máquinas. A taxa da fila não mede a capacidade da placa de rede ou da captura ao vivo. O ensaio força perdas intencionalmente. O temporizador mede disponibilidade do loop de eventos, sem medir latência de entrada física ou apresentação pelo compositor.

## Verificação visual e limites

O modo opcional `--screenshots` grava imagens de dados sintéticos no diretório corrente. Execute-o em um subdiretório de build. As imagens não fazem parte das medições acima. A inspeção cobriu os temas claro e escuro em Wayland, X11 e offscreen, inclusive janela de 960 × 640, interrupção, erro e saturação. O escalonamento 2× foi verificado em offscreen.

O ambiente de validação não concedeu `CAP_NET_RAW`. O teste de loopback recebeu negação de permissão no auxiliar real. Não foram medidos tráfego real, taxas de perda do kernel, desempenho do driver ou tempo de parada de um dispositivo físico.
