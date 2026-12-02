/* asm/rpc_help.h -- Per-method RPC help text (Core-style synopsis, arguments,
 * and result summary) for `help <command>`. Header-only for zero extra link deps. */
#ifndef BMC_RPC_HELP_H
#define BMC_RPC_HELP_H

#include <string.h>

typedef struct {
    const char* name;
    const char* text;
} rpc_help_ent_t;

static const rpc_help_ent_t g_rpc_help_table[] = {
    /* Blockchain */
    {"getbestblockhash", "getbestblockhash\n\nReturns the hash of the best (tip) block in the most-work fully-validated chain.\n\nResult:\n\"hex\"    (string) the block hash, hex-encoded"},
    {"getblock", "getblock \"blockhash\" ( verbosity )\n\nReturns block data for blockhash.\n\nArguments:\n1. blockhash    (string, required) The block hash\n2. verbosity    (numeric, optional, default=1) 0=hex, 1=json, 2=json+tx, 3=json+tx+prevout"},
    {"getblockchaininfo", "getblockchaininfo\n\nReturns an object containing state info regarding blockchain processing (chain, blocks, headers, bestblockhash, difficulty, mediantime, verificationprogress, chainwork, pruned, warnings)."},
    {"getblockcount", "getblockcount\n\nReturns the height of the most-work fully-validated chain.\n\nResult:\nn    (numeric) The current block count"},
    {"getblockfilter", "getblockfilter \"blockhash\" ( \"filtertype\" )\n\nRetrieve a BIP 157 content filter for a particular block (requires -blockfilterindex).\n\nArguments:\n1. blockhash     (string, required) The hash of the block\n2. filtertype    (string, optional, default=\"basic\") The type name of the filter"},
    {"getblockfrompeer", "getblockfrompeer \"blockhash\" peer_id\n\nAttempt to fetch block from a given peer.\n\nArguments:\n1. blockhash    (string, required) The block hash to try to fetch\n2. peer_id      (numeric, required) The peer to fetch it from"},
    {"getblockhash", "getblockhash height\n\nReturns hash of block in best-block-chain at height provided.\n\nArguments:\n1. height    (numeric, required) The height index"},
    {"getblockheader", "getblockheader \"blockhash\" ( verbose )\n\nReturns block header for blockhash.\n\nArguments:\n1. blockhash    (string, required) The block hash\n2. verbose      (boolean, optional, default=true) true=json object, false=hex string"},
    {"getblockstats", "getblockstats hash_or_height ( stats )\n\nCompute per block statistics for a given window.\n\nArguments:\n1. hash_or_height    (string or numeric, required) The block hash or height\n2. stats             (json array, optional) Values to plot"},
    {"getchaintips", "getchaintips\n\nReturn information about all known tips in the block tree, including the main chain as well as orphaned branches."},
    {"getchaintxstats", "getchaintxstats ( nblocks \"blockhash\" )\n\nCompute statistics about the total number and rate of transactions in the chain.\n\nArguments:\n1. nblocks      (numeric, optional) Size of the window in number of blocks\n2. blockhash    (string, optional) The hash of the block that ends the window"},
    {"getdeploymentinfo", "getdeploymentinfo ( \"blockhash\" )\n\nReturns an object containing information regarding deployments of consensus changes (BIP34/66/65/CSV/SegWit/Taproot)."},
    {"getdifficulty", "getdifficulty\n\nReturns the proof-of-work difficulty as a multiple of the minimum difficulty."},
    {"getmempoolancestors", "getmempoolancestors \"txid\" ( verbose )\n\nIf txid is in the mempool, returns all in-mempool ancestors.\n\nArguments:\n1. txid       (string, required) The transaction id\n2. verbose    (boolean, optional, default=false) true=json objects, false=txid array"},
    {"getmempooldescendants", "getmempooldescendants \"txid\" ( verbose )\n\nIf txid is in the mempool, returns all in-mempool descendants.\n\nArguments:\n1. txid       (string, required) The transaction id\n2. verbose    (boolean, optional, default=false) true=json objects, false=txid array"},
    {"getmempoolentry", "getmempoolentry \"txid\"\n\nReturns mempool data for given transaction.\n\nArguments:\n1. txid    (string, required) The transaction id (must be in mempool)"},
    {"getmempoolinfo", "getmempoolinfo\n\nReturns details on the active state of the TX memory pool (loaded, size, bytes, usage, total_fee, maxmempool, mempoolminfee, minrelaytxfee, unbroadcastcount, optimal)."},
    {"getrawmempool", "getrawmempool ( verbose mempool_sequence )\n\nReturns all transaction ids in memory pool.\n\nArguments:\n1. verbose             (boolean, optional, default=false) true=json object, false=txid array\n2. mempool_sequence    (boolean, optional, default=false) Include mempool_sequence"},
    {"gettxout", "gettxout \"txid\" n ( include_mempool )\n\nReturns details about an unspent transaction output.\n\nArguments:\n1. txid               (string, required) The transaction id\n2. n                  (numeric, required) vout number\n3. include_mempool    (boolean, optional, default=true) Whether to include the mempool"},
    {"gettxoutsetinfo", "gettxoutsetinfo ( \"hash_type\" hash_or_height use_index )\n\nReturns statistics about the unspent transaction output set.\n\nArguments:\n1. hash_type         (string, optional, default=\"hash_serialized_3\") \"hash_serialized_3\", \"muhash\", or \"none\"\n2. hash_or_height    (string or numeric, optional) Target height/hash (requires -coinstatsindex)\n3. use_index         (boolean, optional, default=true) Use coinstatsindex"},
    {"gettxspendingprevout", "gettxspendingprevout [{\"txid\":\"hex\",\"vout\":n},...]\n\nScans the mempool to find transactions spending any of the given outputs."},
    {"dumptxoutset", "dumptxoutset \"path\" ( \"type\" )\n\nWrite the serialized UTXO set to a Core-compatible H2TXOUT snapshot file.\n\nArguments:\n1. path    (string, required) Path to the output file\n2. type    (string, optional, default=\"latest\") Snapshot type"},
    {"loadtxoutset", "loadtxoutset \"path\"\n\nValidate and verify a Core-compatible H2TXOUT UTXO snapshot file (magic, version, chain magic, base_blockhash, coin count, and serialized coins).\n\nArguments:\n1. path    (string, required) Path to the snapshot file"},
    {"pruneblockchain", "pruneblockchain height\n\nPrunes block and undo files up to the specified height.\n\nArguments:\n1. height    (numeric, required) Block height to prune up to"},
    {"savemempool", "savemempool\n\nDumps the mempool to disk (mempool.dat)."},
    {"scantxoutset", "scantxoutset \"action\" [scanobjects,...]\n\nScans the unspent transaction output set for entries matching output descriptors.\n\nArguments:\n1. action         (string, required) \"start\", \"abort\", or \"status\"\n2. scanobjects    (json array, optional) Descriptor strings or {desc, range} objects"},
    {"verifychain", "verifychain ( checklevel nblocks )\n\nVerifies blockchain database.\n\nArguments:\n1. checklevel    (numeric, optional, default=3) Verification thoroughness (0-4)\n2. nblocks       (numeric, optional, default=6) Number of blocks to verify (0=all)"},
    /* Control & Util */
    {"getindexinfo", "getindexinfo ( \"index_name\" )\n\nReturns the status of one or all available indices currently running in the node."},
    {"getmemoryinfo", "getmemoryinfo ( \"mode\" )\n\nReturns an object containing information about memory usage."},
    {"getrpcinfo", "getrpcinfo\n\nReturns details of the RPC server (active commands, logpath)."},
    {"help", "help ( \"command\" )\n\nList all commands, or get help for a specified command.\n\nArguments:\n1. command    (string, optional) The command to get help on"},
    {"logging", "logging ( [\"include_category\",...] [\"exclude_category\",...] )\n\nGets and sets the logging configuration."},
    {"stop", "stop\n\nRequest a graceful shutdown of bmcbitcoind."},
    {"uptime", "uptime\n\nReturns the total uptime of the server in seconds."},
    {"createmultisig", "createmultisig nrequired [\"key\",...] ( \"address_type\" )\n\nCreates a multi-signature address with n signature of m keys required."},
    {"deriveaddresses", "deriveaddresses \"descriptor\" ( range )\n\nDerives one or more addresses corresponding to an output descriptor."},
    {"estimatesmartfee", "estimatesmartfee conf_target ( \"estimate_mode\" )\n\nEstimates the approximate fee per kilobyte needed for confirmation within conf_target blocks.\n\nArguments:\n1. conf_target      (numeric, required) Confirmation target in blocks (1 - 1008)\n2. estimate_mode    (string, optional, default=\"conservative\") \"unset\", \"economical\", or \"conservative\""},
    {"getdescriptorinfo", "getdescriptorinfo \"descriptor\"\n\nAnalyses a descriptor and returns canonical form, checksum, and properties."},
    {"validateaddress", "validateaddress \"address\"\n\nReturn information about the given bitcoin address (isvalid, scriptPubKey, isscript, iswitness, witness_version, witness_program)."},
    {"verifymessage", "verifymessage \"address\" \"signature\" \"message\"\n\nVerify a signed message."},
    /* Mining */
    {"getblocktemplate", "getblocktemplate ( {\"mode\":\"str\",\"rules\":[\"str\",...]} )\n\nReturns data needed to construct a block to work on (BIP22/BIP23/SegWit)."},
    {"getmininginfo", "getmininginfo\n\nReturns a json object containing mining-related information (blocks, difficulty, networkhashps, pooledtx, chain, warnings)."},
    {"getnetworkhashps", "getnetworkhashps ( nblocks height )\n\nReturns the estimated network hashes per second based on the last n blocks."},
    {"prioritisetransaction", "prioritisetransaction \"txid\" ( dummy ) fee_delta\n\nAccepts the transaction into mined blocks at a higher (or lower) priority by adding fee_delta satoshis."},
    {"submitblock", "submitblock \"hexdata\"\n\nAttempts to submit new block to network.\n\nArguments:\n1. hexdata    (string, required) The hex-encoded block data to submit"},
    {"submitheader", "submitheader \"hexdata\"\n\nDecode the given hexdata as a header and submit it as a candidate chain tip."},
    /* Network */
    {"addnode", "addnode \"node\" \"command\"\n\nAttempts to add or remove a node from the addnode list (\"add\", \"remove\", \"onetry\")."},
    {"clearbanned", "clearbanned\n\nClear all banned IPs."},
    {"disconnectnode", "disconnectnode ( \"address\" nodeid )\n\nImmediately disconnects from the specified peer node."},
    {"getaddednodeinfo", "getaddednodeinfo ( \"node\" )\n\nReturns information about the given added node, or all added nodes."},
    {"getaddrmaninfo", "getaddrmaninfo\n\nProvides information about the node's address manager (new/tried bucket counts by network)."},
    {"getconnectioncount", "getconnectioncount\n\nReturns the number of connections to other nodes."},
    {"getnettotals", "getnettotals\n\nReturns information about network traffic (totalbytesrecv, totalbytessent, timemillis, uploadtarget)."},
    {"getnetworkinfo", "getnetworkinfo\n\nReturns an object containing P2P networking state (version, subversion, protocolversion, localservices, connections, networks, relayfee, bmc_build_commit)."},
    {"getnodeaddresses", "getnodeaddresses ( count \"network\" )\n\nReturn known addresses which can potentially be used to find new nodes in the network."},
    {"getpeerinfo", "getpeerinfo\n\nReturns data about each connected network peer as a json array of objects."},
    {"getprivatebroadcastinfo", "getprivatebroadcastinfo\n\nReturns status of pending transactions queued for private Tor/I2P broadcast (including attempts_remaining)."},
    {"listbanned", "listbanned\n\nList all manually banned IPs/Subnets."},
    {"ping", "ping\n\nRequests that a ping be sent to all other nodes, to measure ping time."},
    {"setban", "setban \"subnet\" \"command\" ( bantime absolute )\n\nAttempts to add or remove an IP/Subnet from the banned list."},
    {"setnetworkactive", "setnetworkactive state\n\nDisable/enable all p2p network activity."},
    /* Raw Transactions & PSBT */
    {"analyzepsbt", "analyzepsbt \"psbt\"\n\nAnalyzes and provides information about the current status of a PSBT and its inputs."},
    {"combinepsbt", "combinepsbt [\"psbt\",...]\n\nCombine multiple partially signed Bitcoin transactions into one transaction."},
    {"combinerawtransaction", "combinerawtransaction [\"hexstring\",...]\n\nCombine multiple partially signed transactions into one transaction."},
    {"converttopsbt", "converttopsbt \"hexstring\" ( permitsigdata iswitness )\n\nConverts a network serialized transaction to a PSBT."},
    {"createpsbt", "createpsbt [{\"txid\":\"hex\",\"vout\":n},...] [{\"address\":amount},...] ( locktime replaceable )\n\nCreates a transaction in the Partially Signed Transaction format."},
    {"createrawtransaction", "createrawtransaction [{\"txid\":\"hex\",\"vout\":n},...] [{\"address\":amount},...] ( locktime replaceable )\n\nCreate a transaction spending the given inputs and creating new outputs."},
    {"decodepsbt", "decodepsbt \"psbt\"\n\nReturn a JSON object representing the serialized, base64-encoded partially signed Bitcoin transaction."},
    {"decoderawtransaction", "decoderawtransaction \"hexstring\" ( iswitness )\n\nReturn a JSON object representing the serialized, hex-encoded transaction."},
    {"decodescript", "decodescript \"hexstring\"\n\nDecode a hex-encoded script."},
    {"descriptorprocesspsbt", "descriptorprocesspsbt \"psbt\" [\"descriptor\",...] ( \"sighashtype\" bip32derivs finalize )\n\nUpdate all segwit inputs in a PSBT with information from output descriptors and sign if keys are present."},
    {"finalizepsbt", "finalizepsbt \"psbt\" ( extract )\n\nFinalize the inputs of a PSBT. If complete and extract=true, returns the hex transaction."},
    {"getrawtransaction", "getrawtransaction \"txid\" ( verbosity \"blockhash\" )\n\nReturn the raw transaction data (requires -txindex for confirmed non-wallet txs)."},
    {"joinpsbts", "joinpsbts [\"psbt\",...]\n\nJoins multiple distinct PSBTs with different inputs and outputs into one PSBT."},
    {"sendrawtransaction", "sendrawtransaction \"hexstring\" ( maxfeerate maxburnamount )\n\nSubmit a raw transaction (serialized, hex-encoded) to local node and network."},
    {"signrawtransactionwithkey", "signrawtransactionwithkey \"hexstring\" [\"privatekey\",...] ( prevtxs \"sighashtype\" )\n\nSign inputs for raw transaction with provided private keys."},
    {"submitpackage", "submitpackage [\"rawtx\",...] ( maxfeerate maxburnamount )\n\nSubmit a package of raw transactions (serialized, hex-encoded) to local node."},
    {"testmempoolaccept", "testmempoolaccept [\"rawtx\",...] ( maxfeerate )\n\nReturns result of mempool acceptance tests indicating if raw transaction(s) would be accepted."},
    {"utxoupdatepsbt", "utxoupdatepsbt \"psbt\" ( [\"descriptor\",...] )\n\nUpdates all segwit inputs and outputs in a PSBT with data from output descriptors and the UTXO set."},
    /* Wallet */
    {"backupwallet", "backupwallet \"destination\"\n\nSafely copies current wallet file to destination (mode 0600, O_NOFOLLOW, fsync)."},
    {"bumpfee", "bumpfee \"txid\" ( options )\n\nBumps the fee of an opt-in-RBF transaction, replacing it with a new transaction."},
    {"createwallet", "createwallet \"wallet_name\" ( disable_private_keys blank \"passphrase\" avoid_reuse descriptors load_on_startup external_signer )\n\nCreates and loads a new wallet."},
    {"encryptwallet", "encryptwallet \"passphrase\"\n\nEncrypts the wallet with 'passphrase' using BMCWENC3 (RFC 9106 Argon2id 64 MiB + RFC 8439 ChaCha20-Poly1305 AEAD)."},
    {"exportlabels", "exportlabels \"filename\"\n\nExports wallet address labels in BIP329 JSON Lines format (mode 0600, atomic write)."},
    {"importlabels", "importlabels \"filename\"\n\nImports BIP329 JSON Lines address labels into the active wallet."},
    {"fundrawtransaction", "fundrawtransaction \"hexstring\" ( options iswitness )\n\nAdd inputs to a transaction until it has enough in value to meet its out value."},
    {"getaddressinfo", "getaddressinfo \"address\"\n\nReturn information about the given bitcoin address in the active wallet."},
    {"getbalance", "getbalance ( \"dummy\" minconf include_watchonly avoid_reuse )\n\nReturns the total available balance in BTC."},
    {"getnewaddress", "getnewaddress ( \"label\" \"address_type\" )\n\nReturns a new Bitcoin address for receiving payments."},
    {"getrawchangeaddress", "getrawchangeaddress ( \"address_type\" )\n\nReturns a new Bitcoin address for receiving change."},
    {"gettransaction", "gettransaction \"txid\" ( include_watchonly verbose )\n\nGet detailed information about in-wallet transaction <txid>."},
    {"getwalletinfo", "getwalletinfo\n\nReturns an object containing various wallet state info."},
    {"importdescriptors", "importdescriptors requests\n\nImport descriptors into the active wallet."},
    {"listdescriptors", "listdescriptors ( private )\n\nList descriptors imported into a descriptor-enabled wallet."},
    {"listtransactions", "listtransactions ( \"label\" count skip include_watchonly )\n\nReturns up to 'count' most recent wallet transactions."},
    {"listunspent", "listunspent ( minconf maxconf [\"address\",...] include_unsafe query_options )\n\nReturns array of unspent transaction outputs."},
    {"listwallets", "listwallets\n\nReturns a list of currently loaded wallets."},
    {"loadwallet", "loadwallet \"filename\" ( load_on_startup )\n\nLoads a wallet from a wallet file or directory."},
    {"sendtoaddress", "sendtoaddress \"address\" amount ( \"comment\" \"comment_to\" subtractfeefromamount replaceable conf_target \"estimate_mode\" )\n\nSend an amount to a given address."},
    {"signmessage", "signmessage \"address\" \"message\"\n\nSign a message with the private key of an address."},
    {"signrawtransactionwithwallet", "signrawtransactionwithwallet \"hexstring\" ( prevtxs \"sighashtype\" )\n\nSign inputs for raw transaction using keys in the active wallet."},
    {"unloadwallet", "unloadwallet ( \"wallet_name\" load_on_startup )\n\nUnloads the wallet referenced by the request endpoint."},
    {"walletlock", "walletlock\n\nRemoves the wallet encryption key from memory, locking the wallet."},
    {"walletpassphrase", "walletpassphrase \"passphrase\" timeout\n\nStores the wallet decryption key in memory for 'timeout' seconds."},
    {"walletpassphrasechange", "walletpassphrasechange \"oldpassphrase\" \"newpassphrase\"\n\nChanges the wallet passphrase (and upgrades legacy BMCWENC1/BMCWENC2 containers to BMCWENC3 Argon2id+AEAD)."},
    {"walletprocesspsbt", "walletprocesspsbt \"psbt\" ( sign \"sighashtype\" bip32derivs finalize )\n\nUpdate a PSBT with input information from our wallet and then sign inputs we can sign."},
    /* ZMQ & bmc Extensions */
    {"getzmqnotifications", "getzmqnotifications\n\nReturns information about the active ZeroMQ notifications (type, address, hwm)."},
    {"getaddressbalance", "getaddressbalance \"address\"\n\n[bmc extension] Returns confirmed balance, funded/spent totals, and tx count for address (requires -addrindex)."},
    {"getaddresstxs", "getaddresstxs \"address\" ( max_txs )\n\n[bmc extension] Returns transaction history for address (requires -addrindex)."},
    {NULL, NULL}
};

static inline unsigned rpc_help_count(void){
    unsigned n = 0;
    while (g_rpc_help_table[n].name) n++;
    return n;
}

static inline const char* rpc_help_lookup(const char* method){
    if (!method || !method[0]) return NULL;
    for (unsigned i = 0; g_rpc_help_table[i].name; i++){
        if (!strcmp(g_rpc_help_table[i].name, method)) return g_rpc_help_table[i].text;
    }
    return NULL;
}

#endif /* BMC_RPC_HELP_H */
