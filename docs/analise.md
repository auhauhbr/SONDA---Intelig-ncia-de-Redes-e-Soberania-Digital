# Filtros, fluxos e arquivos PCAP

## Filtros de exibição

Em **Pacotes**, escreva uma expressão e pressione Enter ou **Aplicar**. O menu de contexto oferece os protocolos, IPs e portas presentes na linha. **Limpar** restaura todos os registros retidos. A lista guarda as 12 últimas expressões válidas distintas até limpar a sessão. Um erro mantém o filtro anterior.

| Intenção | Expressão |
|---|---|
| TCP nas duas direções | `tcp.port == 443` |
| UDP para a porta 53 | `udp.dstport == 53` |
| Tráfego de uma sub-rede | `tcp && ip.addr == 192.168.1.0/24` |
| Origem e destino | `ip.src == 192.168.1.117 && ip.dst == 203.0.113.14` |
| IPv6 de um prefixo | `ipv6 && ip.src == 2001:db8::/32` |
| Quadros grandes ou truncados | `frame.len > 1000 \|\| decode.status == truncated` |
| Pergunta em consulta ou resposta DNS | `dns.qname contains "example.org"` |
| Excluir uma condição | `!(tcp.port == 443)` |
| Combinar camadas | `(dns \|\| icmp) && !vlan` |

O compilador em C++ produz um predicado por expressão. Não executa código do usuário. A precedência é `!`, depois `&&`, depois `||`, com curto-circuito e agrupamento por parênteses. O limite é de 1.024 bytes de entrada, 16 níveis de aninhamento, 64 operandos unários ou simples somados aos grupos e 255 bytes no literal DNS entre aspas duplas.

- **Camadas** — `eth`, `vlan`, `sll`, `sll2`, `loopback`, `arp`, `ip`, `ipv4`, `ipv6`, `tcp`, `udp`, `icmp`, `icmpv6`, `dns`. Uma resposta DNS por UDP pode satisfazer ambos os filtros. Uma camada reconhecida pode estar incompleta.
- **Endereços** — `ip.addr`, `ip.src` e `ip.dst` com `==` ou `!=` aceitam IP ou CIDR. Os endereços de protocolo do ARP também são pesquisáveis.
- **Números** — `tcp.port`, `tcp.srcport`, `tcp.dstport` e equivalentes UDP, `frame.len` (bytes originais), `frame.caplen` (bytes capturados) e `flow.id` (identificador do fluxo na sessão atual) aceitam `==`, `!=`, `<`, `<=`, `>` e `>=`.
- **DNS** — `dns.qname` aceita `contains`, `==` e `!=` sobre as perguntas efetivamente lidas, sem distinguir maiúsculas ASCII. Não há consulta externa.
- **Decodificação** — `decode.status` aceita `==` e `!=` com `decoded`, `partial`, `truncated`, `malformed` ou `unsupported`.

Um campo ausente falha inclusive em `!=`. Em campos com vários valores, basta um satisfazer a comparação positiva. Para `!=`, nenhum dos valores presentes pode ser igual. A negação lógica inverte o resultado completo. Por exemplo, UDP sem camada TCP satisfaz `!(tcp.port == 443)`, mas falha em `tcp.port != 443`.

A tabela mantém um índice de posições absolutas dos registros visíveis sobre uma única fila de retenção. Ao aplicar, percorre os registros retidos. Cada avaliação reaproveita a conversão binária da origem e do destino nas comparações CIDR do mesmo pacote. A cada lote, remove os índices expirados e avalia somente as novas entradas. A memória adicional do índice é proporcional ao limite de registros, sem nova cópia dos bytes. A contagem de retidos e os indicadores globais não dependem do filtro.

## Conexões observadas

O leitor decodifica no processo comum. Sob o mutex da sessão, o motor atualiza os agregados e atribui um identificador antes da tentativa de inserir o registro na fila. Para uma sessão ao vivo encerrada normalmente, com a tabela atualizada e antes da limpeza, valem as relações abaixo.

```text
observados = perdas no IPC + analisados
analisados = recusas da fila + removidos por retenção + retidos
analisados = agrupados em fluxos + registros sem chave suficiente
```

Durante a leitura há ainda registros aguardando na fila. Os descartes informados pela libpcap ficam separados. As perdas internas não medem a qualidade da conexão de Internet.

Cada fluxo usa sessão, interface, protocolo IP e par de extremos em ordem canônica. SLL2 inclui o índice da interface. TCP e UDP exigem as duas portas, inclusive para DNS. Outros protocolos IP e ARP com endereços de protocolo conhecidos usam os endereços sem portas. Mensagens ICMP distintas podem compartilhar o mesmo fluxo. Fragmentos sem portas TCP ou UDP continuam nos totais de análise e ficam fora dos fluxos de transporte.

**A** é a origem do primeiro registro e **B** é o destino. A tabela separa os dois sentidos em pacotes e bytes originais. Os horários indicam os extremos temporais dos registros e a duração é a diferença entre eles. Os números de sequência indicam a ordem de leitura. O motor não infere uma sessão TCP estabelecida, encerramento TCP ou estado de transporte UDP.

O sentido inicial considera os endereços conhecidos no início da captura. Dois extremos locais indicam comunicação local. Somente A local indica saída e somente B local indica entrada. Dois endereços privados ou link-local sem correspondência local indicam tráfego interno estimado. Os demais casos ficam indeterminados. Loopback é local. Arquivos não herdam os endereços do computador que os abriu. VPNs, bridges, NAT, contêineres e a fonte `any` podem ocultar o contexto ou duplicar observações. O rótulo descreve evidência do ponto de captura.

### Cobertura e limites

- Até 4.096 fluxos simultâneos e 4.096 IPs de destino por sessão. O orçamento de admissão é de 5 MiB estimados, com 1.280 bytes por posição para linha, índice e destino. A estimativa não inclui alocador, conjunto de interfaces, cópia temporária de apresentação ou Qt. As estruturas de conexão não retêm conteúdo de pacotes.
- A cada pacote analisado, o maior timestamp observado avança o relógio de expiração. Após 300 segundos de inatividade nesse relógio, o detalhe expira. Em saturação sai o fluxo menos recentemente observado. Uma ocorrência posterior cria novo identificador. Os totais e a distribuição por protocolo permanecem acumulados.
- O índice de destinos conta IPs de destino nos dois sentidos, inclusive respostas. Mantém volumes dos primeiros IPs admitidos e sinaliza cobertura parcial quando um novo destino não cabe. Os dados de localização, ASN, fornecedores e controle empresarial continuam reservados para análise posterior com fontes verificáveis.
- A tela visível consulta as mudanças a cada 750 ms. Os cabeçalhos ordenam, a pesquisa restringe endereços e portas e os seletores restringem protocolo e sentido inicial. **Ver pacotes do fluxo** aplica `flow.id` aos registros ainda retidos. O detalhe informa quando há apenas uma parte disponível.

## PCAP clássico

Em **Pacotes**, use **Abrir PCAP** após limpar a sessão anterior. O leitor abre um arquivo regular no processo comum, verifica o cabeçalho e usa a libpcap em uma thread com cancelamento. Nenhum caminho passa pelo auxiliar. O avanço usa a posição em bytes. A fila aguarda espaço e o botão **Cancelar** acorda a leitura mesmo em saturação. A tabela continua sujeita aos limites de retenção. O cancelamento ou uma falha preserva os registros já processados. A duração usa os timestamps do arquivo. Taxas ao vivo e descartes do sistema ficam indisponíveis.

Após a parada e a entrega do último lote, **Exportar PCAP** oferece todos os retidos, os visíveis ou a seleção de linhas com Ctrl ou Shift. Confira as quantidades antes de confirmar. O escritor usa referências imutáveis em segundo plano. A limpeza fica bloqueada até o fim. Um arquivo temporário privado no diretório escolhido recebe os registros e substitui o destino por renomeação atômica somente após gravação bem-sucedida. A substituição exige confirmação.

Durante a exportação, **Cancelar** ou fechar a janela solicita a interrupção. O escritor verifica o pedido entre registros e antes de publicar o resultado. Se cancelar a tempo, remove o temporário e preserva o destino anterior. A operação pode ter de aguardar uma escrita ou sincronização de disco já iniciada. Depois da renomeação, o arquivo está salvo e não há reversão automática.

A versão suporta PCAP clássico em microssegundos, um enlace por arquivo e até 65.535 bytes capturados por registro. A exportação aceita Ethernet, SLL, SLL2, RAW, NULL e LOOP com segundos entre zero e 2.147.483.647. Um enlace legível pela libpcap pode não ter decodificação correspondente. NULL com ordem de bytes incompatível, PCAPNG e PCAP em nanossegundos são rejeitados na abertura. Os registros preservam horários, enlace, comprimentos originais e bytes disponíveis. O cabeçalho global é recriado e a sequência é renumerada na reimportação.

Os arquivos podem conter dados confidenciais. A exportação manual grava bytes reais, sem anonimização. Não há gravação contínua, upload ou resolução de nomes.
