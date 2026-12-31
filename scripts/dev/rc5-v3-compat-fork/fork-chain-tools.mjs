#!/usr/bin/env node
/**
 * Portable Base Anvil fork helpers for RC5 / v3 compatibility testing.
 * Zero private keys on disk; enforces loopback 127.0.0.1 + chainId 8453 on every call.
 *
 * Requires `viem` via standard Node resolution or optional `VIEM_PACKAGE_JSON=/path/to/package.json`.
 */
import { createRequire } from 'node:module';
import path from 'node:path';

const ENTRYPOINT = '0xE1365ed47353De2F8A6a69E271e36650A9EE368F';
const STORAGE = '0x0C1EeA2A3361B80AC0e42179335dB536A951760b';
const AUTHORITY_GATEWAY = '0x09dbe796f40eceffeaccf243c3d758c4c1d8d87d';
const USDC_BASE = '0x833589fcd6edb6e08f4c7c32d4f71b54bda02913';
const CHAIN_ID = 8453;

function loadViem() {
  const req = process.env.VIEM_PACKAGE_JSON
    ? createRequire(path.resolve(process.env.VIEM_PACKAGE_JSON))
    : createRequire(import.meta.url);
  return {
    viem: req('viem'),
    accounts: req('viem/accounts'),
    chains: req('viem/chains'),
  };
}

function assertLoopback(endpoint) {
  const url = new URL(endpoint);
  if (url.protocol !== 'http:' || url.hostname !== '127.0.0.1' || !url.port) {
    throw new Error(`Loopback Anvil RPC required (got ${endpoint})`);
  }
}

async function assertAnvilBase(publicClient) {
  const info = await publicClient.request({ method: 'anvil_nodeInfo' });
  const isAnvil =
    Boolean(info?.forkConfig?.forkBlockNumber || info?.forkConfig?.forkBlockHash || info?.forkBlockNumber) ||
    String(await publicClient.request({ method: 'web3_clientVersion' })).toLowerCase().includes('anvil');
  if (!isAnvil) throw new Error('Expected an Anvil fork node');
  const chainId = await publicClient.getChainId();
  if (chainId !== CHAIN_ID) throw new Error(`Expected chainId ${CHAIN_ID}, got ${chainId}`);
}

function parseFlag(args, name, fallback) {
  const idx = args.indexOf(name);
  if (idx === -1 || idx + 1 >= args.length) return fallback;
  return args[idx + 1];
}

async function cmdCreateChannel(rpcUrl) {
  assertLoopback(rpcUrl);
  const { viem, accounts, chains } = loadViem();
  const { createPublicClient, createWalletClient, http, parseAbi, encodeAbiParameters, decodeEventLog, parseEther, toHex } = viem;
  const account = accounts.privateKeyToAccount(accounts.generatePrivateKey());
  const transport = http(rpcUrl, { timeout: 120_000, retryCount: 0 });
  const pub = createPublicClient({ chain: chains.base, transport });
  const wallet = createWalletClient({ chain: chains.base, account, transport });
  await assertAnvilBase(pub);

  await pub.request({ method: 'anvil_setBalance', params: [account.address, toHex(parseEther('20'))] });
  const [fee] = await pub.readContract({
    address: STORAGE,
    abi: parseAbi(['function channelCreationFee() view returns (uint256,address)']),
    functionName: 'channelCreationFee',
  });
  const factoryAbi = parseAbi([
    'function createChannel(uint8,uint8,string,string,bytes) payable returns (address)',
    'event ChannelCreated(uint8 indexed channelType,uint8 indexed scope,address indexed creator,address channel,address factoryAddr)',
  ]);
  const emptyConfig = encodeAbiParameters([{ type: 'bytes[]' }, { type: 'bytes[]' }, { type: 'bytes[]' }], [[], [], []]);
  const args = [1, 1, 'Isolated RC5 v3 Compat Channel', 'ipfs://fixture', emptyConfig];
  const { request } = await pub.simulateContract({
    account: account.address,
    address: ENTRYPOINT,
    abi: factoryAbi,
    functionName: 'createChannel',
    args,
    value: fee,
  });
  const hash = await wallet.writeContract({ ...request, account });
  const receipt = await pub.waitForTransactionReceipt({ hash, timeout: 120_000 });
  if (receipt.status !== 'success') throw new Error('Channel creation reverted');

  let selected = null;
  for (const log of receipt.logs) {
    if (log.address.toLowerCase() !== ENTRYPOINT.toLowerCase()) continue;
    try {
      const evt = decodeEventLog({ abi: factoryAbi, data: log.data, topics: log.topics });
      if (evt.eventName === 'ChannelCreated') selected = evt.args;
    } catch {}
  }
  if (!selected || selected.creator.toLowerCase() !== account.address.toLowerCase() || Number(selected.scope) !== 1) {
    throw new Error('ChannelCreated event missing or unexpected');
  }
  const code = await pub.getCode({ address: selected.channel });
  if (!code || code === '0x') throw new Error('Created channel has no bytecode');

  console.log(
    JSON.stringify({
      entrypoint: ENTRYPOINT,
      channel: selected.channel,
      creator: account.address,
      transaction: hash,
      block: Number(receipt.blockNumber),
      fee_wei: String(fee),
    }),
  );
}

async function cmdFundWallet(rpcUrl, targetAddr, rest) {
  assertLoopback(rpcUrl);
  const ethAmount = parseFlag(rest, '--eth', '10');
  const usdcAmount = parseFlag(rest, '--usdc', '500');
  const { viem, chains } = loadViem();
  const { createPublicClient, http, getAddress, keccak256, encodeAbiParameters, parseAbi, parseEther, parseUnits, toHex } = viem;
  const pub = createPublicClient({ chain: chains.base, transport: http(rpcUrl, { timeout: 30_000, retryCount: 0 }) });
  await assertAnvilBase(pub);

  const addr = getAddress(targetAddr);
  await pub.request({ method: 'anvil_setBalance', params: [addr, toHex(parseEther(String(ethAmount)))] });

  const usdcRaw = parseUnits(String(usdcAmount), 6);
  const usdcHex = '0x' + usdcRaw.toString(16).padStart(64, '0');
  const balAbi = parseAbi(['function balanceOf(address) view returns (uint256)']);
  let matchedSlot = null;
  for (const slot of [9n, 0n, 1n, 2n, 5n, 10n]) {
    const key = keccak256(encodeAbiParameters([{ type: 'address' }, { type: 'uint256' }], [addr, slot]));
    const prev = await pub.getStorageAt({ address: USDC_BASE, slot: key });
    await pub.request({ method: 'anvil_setStorageAt', params: [USDC_BASE, key, usdcHex] });
    const bal = await pub.readContract({ address: USDC_BASE, abi: balAbi, functionName: 'balanceOf', args: [addr] });
    if (bal === usdcRaw) {
      matchedSlot = String(slot);
      break;
    }
    await pub.request({ method: 'anvil_setStorageAt', params: [USDC_BASE, key, prev || ('0x' + '0'.repeat(64))] });
  }
  if (matchedSlot === null) throw new Error('USDC balance storage slot not found');

  console.log(
    JSON.stringify({
      address: addr,
      eth: String(ethAmount),
      usdc: String(usdcAmount),
      usdc_raw: String(usdcRaw),
      usdc_slot: matchedSlot,
    }),
  );
}

async function cmdVerifyRetention(rpcUrl, buyerAddr, rest) {
  assertLoopback(rpcUrl);
  const rc5Ledger = parseFlag(rest, '--rc5-ledger', null);
  const rc5TokenId = parseFlag(rest, '--rc5-token-id', null);
  const rc5Operative = parseFlag(rest, '--rc5-operative', null);
  const rc4Ledger = parseFlag(rest, '--rc4-ledger', null);
  const rc4TokenId = parseFlag(rest, '--rc4-token-id', null);
  const rc4Operative = parseFlag(rest, '--rc4-operative', null);
  if (!rc5Ledger || !rc5TokenId || !rc5Operative || !rc4Ledger || !rc4TokenId || !rc4Operative) {
    throw new Error('Missing --rc5-ledger/--rc5-token-id/--rc5-operative/--rc4-ledger/--rc4-token-id/--rc4-operative');
  }
  const { viem, chains } = loadViem();
  const { createPublicClient, http, getAddress, parseAbi } = viem;
  const pub = createPublicClient({ chain: chains.base, transport: http(rpcUrl, { timeout: 30_000, retryCount: 0 }) });
  await assertAnvilBase(pub);

  const gwAbi = parseAbi([
    'function hasAccess(address user, address ledger, uint256 tokenId) view returns (bool)',
    'function sellersOf(address operative, uint256 tokenId) view returns (address[])',
    'function listings(address operative, uint256 tokenId, address seller) view returns (uint256 quantity, uint256 price, address payToken)',
  ]);
  const opAbi = parseAbi([
    'function balanceOf(address, uint256) view returns (uint256)',
    'function OP_TYPE() view returns (uint16)',
  ]);

  const buyer = getAddress(buyerAddr);
  async function inspect(label, ledgerHex, tokenIdHex, opHex) {
    const ledger = getAddress(ledgerHex);
    const op = getAddress(opHex);
    const tokenId = BigInt(tokenIdHex);
    const hasAccess = Boolean(await pub.readContract({ address: AUTHORITY_GATEWAY, abi: gwAbi, functionName: 'hasAccess', args: [buyer, ledger, tokenId] }));
    const balance = await pub.readContract({ address: op, abi: opAbi, functionName: 'balanceOf', args: [buyer, 1n] });
    const sellers = (await pub.readContract({ address: AUTHORITY_GATEWAY, abi: gwAbi, functionName: 'sellersOf', args: [op, 1n] })).map((s) => s.toLowerCase());
    const listing = await pub.readContract({ address: AUTHORITY_GATEWAY, abi: gwAbi, functionName: 'listings', args: [op, 1n, buyer] });
    const opType = Number(await pub.readContract({ address: op, abi: opAbi, functionName: 'OP_TYPE' }));
    return {
      label,
      ledger: ledger.toLowerCase(),
      token_id: tokenIdHex.toLowerCase(),
      operative: op.toLowerCase(),
      op_type: opType,
      has_access: hasAccess,
      access_balance: String(balance),
      buyer_listed_for_resale: sellers.includes(buyer.toLowerCase()) || listing[0] > 0n,
      buyer_listing_qty: String(listing[0]),
    };
  }

  const rc5 = await inspect('rc5', rc5Ledger, rc5TokenId, rc5Operative);
  const rc4 = await inspect('rc4', rc4Ledger, rc4TokenId, rc4Operative);
  const ok =
    rc5.has_access &&
    BigInt(rc5.access_balance) >= 1n &&
    !rc5.buyer_listed_for_resale &&
    rc4.has_access &&
    BigInt(rc4.access_balance) >= 1n &&
    !rc4.buyer_listed_for_resale;
  const out = { buyer: buyer.toLowerCase(), retained_both_before_resale: ok, rc5, rc4 };
  console.log(JSON.stringify(out, null, 2));
  if (!ok) process.exitCode = 1;
}

const [cmd, rpcUrl, arg3, ...rest] = process.argv.slice(2);
try {
  if (cmd === 'create-channel' && rpcUrl) {
    await cmdCreateChannel(rpcUrl);
  } else if (cmd === 'fund-wallet' && rpcUrl && arg3) {
    await cmdFundWallet(rpcUrl, arg3, rest);
  } else if (cmd === 'verify-retention' && rpcUrl && arg3) {
    await cmdVerifyRetention(rpcUrl, arg3, rest);
  } else {
    console.error('Usage:\n  fork-chain-tools.mjs create-channel <rpc-url>\n  fork-chain-tools.mjs fund-wallet <rpc-url> <address> [--eth 10] [--usdc 500]\n  fork-chain-tools.mjs verify-retention <rpc-url> <buyer> --rc5-ledger .. --rc5-token-id .. --rc5-operative .. --rc4-ledger .. --rc4-token-id .. --rc4-operative ..');
    process.exitCode = 2;
  }
} catch (err) {
  console.error(err?.shortMessage || err?.message || String(err));
  process.exitCode = 1;
}
