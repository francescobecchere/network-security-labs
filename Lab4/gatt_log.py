
import struct # importo il modulo per interpretare i dati binari
import re # importo il modulo per cercare la flag tramite espressioni regolari
from pathlib import Path # importo la classe per gestire i file
import sys # importo il modulo per leggere gli argomenti da terminale


# definisco l'access address della connessione del sensore ENV-MeetingRoom
ACCESS_ADDRESS = 0xDCBA2DC9

# definisco il value handle della caratteristica Log Data
HANDLE_LOG = 0x002E


# creo una funzione che legge i singoli pacchetti del file PCAP
def leggi_pacchetti(percorso):

    # apro il file PCAP in modalità di lettura binaria
    with open(percorso, 'rb') as file:

        # leggo i primi 24 byte che costituiscono l'intestazione globale del PCAP
        header = file.read(24)

        # verifico la lunghezza dell'intestazione e il magic number
        # d4c3b2a1 identifica un file PCAP in formato little-endian
        if len(header) != 24 or header[:4] != bytes.fromhex('d4c3b2a1'):
            raise ValueError('Formato PCAP non valido')

        # leggo il link type presente a partire dal byte 20 dell'intestazione
        # <I indica un intero senza segno di 4 byte in formato little-endian
        # il valore 256 identifica BLE Link Layer con pseudo-header
        if struct.unpack_from('<I', header, 20)[0] != 256:
            raise ValueError('Link type non supportato')

        # leggo i 16 byte dell'intestazione di ogni pacchetto
        # il ciclo termina quando raggiungo la fine del file
        while intestazione := file.read(16):

            # verifico che l'intestazione del pacchetto sia completa
            if len(intestazione) != 16:
                raise ValueError('Intestazione pacchetto incompleta')

            # interpreto l'intestazione come quattro interi di 4 byte
            # contiene timestamp, frazione del timestamp, lunghezza catturata
            # e lunghezza originale del pacchetto
            # utilizzo soltanto la lunghezza effettivamente catturata
            _, _, lunghezza, _ = struct.unpack('<IIII', intestazione)

            # leggo il numero di byte corrispondente al pacchetto
            pacchetto = file.read(lunghezza)

            # verifico che il pacchetto non sia troncato
            if len(pacchetto) != lunghezza:
                raise ValueError('Pacchetto troncato')

            # restituisco un pacchetto alla volta senza caricare tutto il file
            yield pacchetto


# creo una funzione che estrae i frammenti e ricostruisce il log
def ricostruisci_log(percorso):

    # creo un dizionario in cui associo ogni numero di sequenza al suo testo
    frammenti = {}

    notifiche = 0 # inizializzo il contatore delle notifiche valide
    duplicati = 0 # inizializzo il contatore dei frammenti duplicati

    # analizzo tutti i pacchetti presenti nella cattura
    for pacchetto in leggi_pacchetti(percorso):

        # scarto i pacchetti troppo corti per contenere i campi necessari
        if len(pacchetto) < 28:
            continue

        # i primi 10 byte costituiscono lo pseudo-header BLE
        # i successivi 4 byte contengono l'access address
        # converto questi byte in un intero little-endian
        access_address = int.from_bytes(pacchetto[10:14], 'little')

        # considero soltanto i pacchetti della connessione ENV-MeetingRoom
        if access_address != ACCESS_ADDRESS:
            continue # passo al pacchetto successivo

        # rimuovo i primi 14 byte, cioè pseudo-header e access address
        # rimuovo anche gli ultimi 3 byte che costituiscono il CRC
        dati = pacchetto[14:-3]

        # applico la maschera 0x03 per leggere i due bit del campo LLID
        # il valore 0x02 indica l'inizio di un messaggio L2CAP o un messaggio completo
        # verifico anche che la lunghezza dichiarata coincida con quella effettiva
        if dati[0] & 0x03 != 0x02 or dati[1] != len(dati) - 2:
            continue

        # leggo l'intestazione L2CAP subito dopo i 2 byte dell'header BLE
        # <HH indica due interi senza segno di 2 byte in little-endian
        # il primo rappresenta la lunghezza, il secondo il channel identifier
        lunghezza, cid = struct.unpack_from('<HH', dati, 2)

        # il CID 0x0004 identifica il protocollo ATT
        # verifico anche che la lunghezza del payload L2CAP sia corretta
        if cid != 0x0004 or lunghezza != len(dati) - 6:
            continue

        # dopo i 2 byte dell'header BLE e i 4 byte dell'header L2CAP
        # trovo l'opcode del messaggio ATT
        # 0x1B identifica una Handle Value Notification
        if dati[6] != 0x1B:
            continue

        # leggo i 2 byte successivi all'opcode che contengono il value handle
        handle = int.from_bytes(dati[7:9], 'little')

        # considero soltanto le notifiche della caratteristica Log Data
        if handle != HANDLE_LOG:
            continue

        # i primi 2 byte del valore della notifica contengono la sequenza
        # converto il numero di sequenza da little-endian a intero
        seq = int.from_bytes(dati[9:11], 'little')

        # tutti i byte successivi costituiscono il frammento di testo
        testo = dati[11:]

        notifiche += 1 # incremento il numero di notifiche valide

        # verifico se ho già ricevuto un frammento con questa sequenza
        if seq in frammenti:

            # se due frammenti hanno la stessa sequenza ma contenuto diverso
            # interrompo il programma perché il log potrebbe essere corrotto
            if frammenti[seq] != testo:
                raise ValueError(f'Frammenti discordanti: {seq}')

            duplicati += 1 # incremento il contatore dei duplicati

        # se la sequenza non è ancora presente nel dizionario
        else:

            # salvo il frammento associandolo al suo numero di sequenza
            frammenti[seq] = testo

    # verifico di aver trovato almeno un frammento del log
    if not frammenti:
        raise ValueError('Nessun frammento trovato')

    # ordino in modo crescente i numeri di sequenza presenti nel dizionario
    sequenze = sorted(frammenti)

    # creo la lista delle sequenze attese da 0 fino all'ultima ricevuta
    # confronto questa lista con le sequenze effettivamente catturate
    # se non coincidono significa che manca almeno un frammento
    if sequenze != list(range(sequenze[-1] + 1)):
        raise ValueError('Mancano uno o più frammenti')

    # concateno i frammenti seguendo l'ordine crescente delle sequenze
    # b''.join unisce tutti i frammenti senza inserire caratteri aggiuntivi
    # converto il risultato da byte a stringa tramite la codifica UTF-8
    log = b''.join(
        frammenti[seq] for seq in sequenze
    ).decode('utf-8')

    # salvo il log ricostruito in un file di testo
    # encode converte nuovamente la stringa in byte
    Path('meetingroom_log.txt').write_bytes(log.encode('utf-8'))

    # stampo le informazioni relative ai frammenti analizzati
    print(f'Notifiche: {notifiche}')
    print(f'Frammenti unici: {len(frammenti)}')
    print(f'Duplicati: {duplicati}')

    print(log) # stampo il contenuto completo del log ricostruito

    # utilizzo un'espressione regolare per individuare la flag nel log
    # cerco tutte le stringhe che iniziano con netsec{ e terminano con }
    # findall restituisce una lista delle corrispondenze trovate
    # join converte la lista in una stringa da stampare
    print('Flag:', ', '.join(re.findall(r'netsec\{[^}]+\}', log)))


# avvio il programma soltanto se eseguo direttamente questo file
if __name__ == '__main__':

    # se specifico un argomento da terminale lo utilizzo come percorso del PCAP
    # altrimenti utilizzo il nome predefinito della cattura
    percorso = sys.argv[1] if len(sys.argv) > 1 else 'capture-2 (1)(1).pcap'

    # richiamo la funzione per estrarre e ricostruire il log
    ricostruisci_log(percorso)
