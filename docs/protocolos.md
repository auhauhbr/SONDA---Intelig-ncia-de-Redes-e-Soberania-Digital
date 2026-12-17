# Decodificação local de pacotes

## Contrato e limites

`protocols::decode(link, bytes, original)` interpreta um quadro por chamada. A entrada é uma visão não proprietária de até 65.535 bytes. O resultado possui os textos variáveis. Os nomes fixos referenciam literais do programa. Cada campo registra posição absoluta e extensão em bytes. Subcampos de bits compartilham os octetos que os contêm. Um nome DNS comprimido aponta para sua representação no campo, inclusive o ponteiro, sem incluir bytes remotos no destaque.

`Region` tem dois limites independentes. Cada leitura confere o deslocamento e a quantidade contra o espaço restante no protocolo e depois contra a parte realmente capturada. Uma sub-região só reduz esses limites. A leitura de inteiros monta bytes em ordem de rede, inclusive em posições desalinhadas. `DLT_NULL` usa a ordem nativa da família. O motor não faz consultas de nomes ou de endereços.

| Estado | Interpretação |
| --- | --- |
| Decodificado | A estrutura suportada foi lida. Checksums são exibidos como recebidos, sem verificação de integridade. |
| Parcial | Há campos conhecidos, mas seria necessária remontagem, outro interpretador ou mais recursos que o limite estabelecido. |
| Truncado | O comprimento original excede a captura. O motor preserva campos completos disponíveis. |
| Malformado | Há uma contradição estrutural detectável nos dados disponíveis. Tem prioridade sobre truncamento. O inspetor também mostra os dois comprimentos. |
| Não suportado | O enlace ou protocolo não é tratado. Camadas anteriores permanecem disponíveis. |

Há limites de 32 camadas, 384 campos e 32.768 bytes de valores textuais por quadro. As listas de opções avançam por comprimentos positivos. O motor interrompe a interpretação do registro ao atingir um limite. O controlador preserva a sessão e a ordem dos próximos registros.

## Cobertura e referências

- **Enlace.** [Ethernet II](https://www.rfc-editor.org/rfc/rfc894.html) e [registros IEEE 802 da IANA](https://www.iana.org/assignments/ieee-802-numbers/ieee-802-numbers.xhtml). Até quatro tags 802.1Q ou de provedor (0x8100 e 0x88A8), com prioridade, DEI e VID. LLC e SNAP ficam fora da cobertura. [SLL e SLL2 da libpcap](https://github.com/the-tcpdump-group/libpcap/blob/master/pcap/sll.h) usam 16 e 20 bytes. Em SLL2, o índice identifica a interface informada no cabeçalho. A fonte de captura continua sendo a escolhida, inclusive `any`. No Linux, loopback pode ser apresentado como Ethernet. O motor aceita ainda [NULL e LOOP](https://github.com/the-tcpdump-group/libpcap/blob/master/pcap/dlt.h) para famílias IP conhecidas, sem alterar os enlaces autorizados no auxiliar.
- **ARP.** A [RFC 826](https://www.rfc-editor.org/rfc/rfc826.html) define os tamanhos variáveis. Endereços de hardware são mostrados em hexadecimal. Os tipos IPv4 e IPv6 exigem tamanhos compatíveis. A operação aparece mesmo quando o código não tem um nome conhecido.
- **IPv4.** [RFC 791](https://www.rfc-editor.org/rfc/rfc791.html) e [RFC 7126](https://www.rfc-editor.org/rfc/rfc7126.html). O IHL delimita as opções. Há validação de EOL, NOP, rotas, timestamp e Router Alert. Outras opções de comprimento válido aparecem por número e bytes. O comprimento IP exclui preenchimento Ethernet.
- **IPv6.** [RFC 8200](https://www.rfc-editor.org/rfc/rfc8200.html) e [RFC 4302](https://www.rfc-editor.org/rfc/rfc4302.html). Até oito extensões entre Hop-by-Hop, destino, roteamento, fragmentação e AH. O tratamento de AH é estrutural, sem autenticação. ESP, jumbogramas, mobilidade e demais extensões não interpretadas interrompem a leitura. Em ambas as versões IP, fragmentos que exigem remontagem ficam sem portas, inclusive o primeiro. Fragmento atômico IPv6 pode prosseguir.
- **TCP e UDP.** [RFC 9293](https://www.rfc-editor.org/rfc/rfc9293.html), [opções TCP](https://www.iana.org/assignments/tcp-parameters/tcp-parameters.xhtml), [SACK](https://www.rfc-editor.org/rfc/rfc2018.html), [escala de janela e timestamps](https://www.rfc-editor.org/rfc/rfc7323.html) e [RFC 768](https://www.rfc-editor.org/rfc/rfc768.html). O motor mostra as flags em conjunto, MSS, escala, SACK permitido, blocos SACK, TSval e TSecr. UDP requer comprimento igual ao espaço declarado restante no IP. Payload disponível conta apenas bytes presentes. A porta não determina HTTP ou TLS.
- **ICMP e ICMPv6.** [RFC 792](https://www.rfc-editor.org/rfc/rfc792.html), [RFC 4443](https://www.rfc-editor.org/rfc/rfc4443.html) e [RFC 4861](https://www.rfc-editor.org/rfc/rfc4861.html). Eco, destino inacessível, tempo excedido, problema de parâmetro, redirecionamento IPv4, pacote grande demais IPv6 e descoberta IPv6 de roteadores e vizinhos (133 a 136). Não há recursão em datagramas citados. Outros tipos, como timestamp ICMP e redirecionamento ICMPv6, recebem apenas campos comuns.
- **DNS.** [RFC 1035](https://www.rfc-editor.org/rfc/rfc1035.html), [AAAA](https://www.rfc-editor.org/rfc/rfc3596.html), [EDNS](https://www.rfc-editor.org/rfc/rfc6891.html), [DNS sobre TCP](https://www.rfc-editor.org/rfc/rfc7766.html) e [riscos de implementação](https://www.rfc-editor.org/rfc/rfc9267.html). Na porta 53, o motor exige payload integral e interpreta UDP ou até quatro mensagens TCP com prefixo de tamanho por segmento. Sem remontagem, uma continuação TCP não tem fronteira garantida. São aceitos até 64 itens no total das seções por mensagem. O motor lê A e AAAA da classe IN, CNAME, NS, PTR, MX, TXT e estrutura de OPT. Tipos adicionais ficam parciais. Octetos de controle e separadores em nomes ou textos recebem escape decimal. Sem inspeção de DoH ou DoT.

A compressão DNS aceita somente deslocamentos anteriores ao nome atual, fora do cabeçalho, em fronteiras de rótulos já lidas. Cada salto reduz o limite superior. São permitidos até 16 saltos, 63 bytes por rótulo e 255 bytes no nome expandido, incluindo comprimentos e raiz. O consumo de RDATA deve coincidir com RDLENGTH. A política conservadora pode rejeitar referências a nomes dentro de registros desconhecidos.

## Modelo para análise posterior

`Traffic` associa um pacote aos bytes originais e capturados, ao número de protocolo IP, aos endereços e às portas disponíveis. Campos opcionais diferenciam ausência de zero. A classificação usa prefixos locais e especiais com base nos registros [IPv4](https://www.iana.org/assignments/iana-ipv4-special-registry/iana-ipv4-special-registry.xhtml) e [IPv6](https://www.iana.org/assignments/iana-ipv6-special-registry/iana-ipv6-special-registry.xhtml) da IANA. O filtro é conservador, inclui blocos de documentação e exclui endereços de hardware. `GlobalCandidate` apenas sinaliza um candidato. Não comprova roteabilidade, direção da conexão, país, titularidade ou controle. A lista embutida exige revisão periódica.

## Fuzzing reproduzível

```bash
cmake -S . -B build/fuzz -G Ninja -DCMAKE_BUILD_TYPE=RelWithDebInfo \
  -DCMAKE_CXX_COMPILER=clang++ -DSONDA_FUZZ=ON -DSONDA_SANITIZERS=ON
cmake --build build/fuzz --target sonda_fuzz
mkdir -p build/fuzz/corpus
cd build/fuzz
UBSAN_OPTIONS=halt_on_error=1 ./sonda_fuzz corpus -runs=1000000 -max_len=65536 -timeout=8 -seed=300
```

O primeiro byte seleciona o enlace ou uma camada a envolver com cabeçalhos sintéticos. O alvo testa também truncamento, tamanho dos metadados e associação de campos aos bytes. O corpus evolui entre execuções e altera a cobertura. Use exclusivamente entradas sintéticas em diretórios ignorados.
