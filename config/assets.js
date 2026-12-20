// config/assets.js
const ASSET_CONFIG = {
  NGN:  { symbol: 'NGN',  scale: 100,       decimals: 2, enabledTrade: false, enabledWithdraw: true,  requiresTag: false },
  USDT: { symbol: 'USDT', scale: 100,       decimals: 2, enabledTrade: true,  enabledWithdraw: true,  requiresTag: false, networks: ['TRC20', 'BEP20', 'ERC20', 'SOL'] },
  USDC: { symbol: 'USDC', scale: 100,       decimals: 2, enabledTrade: true,  enabledWithdraw: true,  requiresTag: false, networks: ['SOL', 'BEP20', 'ERC20'] },
  BTC:  { symbol: 'BTC',  scale: 100_000_000, decimals: 8, enabledTrade: true, enabledWithdraw: true, requiresTag: false, networks: ['BITCOIN'] },
  ETH:  { symbol: 'ETH',  scale: 1_000_000, decimals: 6, enabledTrade: true,  enabledWithdraw: true,  requiresTag: false, networks: ['ERC20'] },
  BNB:  { symbol: 'BNB',  scale: 1_000_000, decimals: 6, enabledTrade: true,  enabledWithdraw: true,  requiresTag: false, networks: ['BEP20'] },
  SOL:  { symbol: 'SOL',  scale: 1_000_000, decimals: 6, enabledTrade: true,  enabledWithdraw: true,  requiresTag: false, networks: ['SOL'] },
  TRX:  { symbol: 'TRX',  scale: 1_000_000, decimals: 6, enabledTrade: true,  enabledWithdraw: true,  requiresTag: false, networks: ['TRC20'] },
  LTC:  { symbol: 'LTC',  scale: 1_000_000, decimals: 6, enabledTrade: true,  enabledWithdraw: true,  requiresTag: false, networks: ['LTC'] },
  DOGE: { symbol: 'DOGE', scale: 100,       decimals: 2, enabledTrade: true,  enabledWithdraw: true,  requiresTag: false, networks: ['DOGE'] },
};

const STARTER_CRYPTO_ASSETS = Object.keys(ASSET_CONFIG).filter((k) => k !== 'NGN');

function getAssetConfig(asset) {
  const sym = String(asset || '').trim().toUpperCase();
  return ASSET_CONFIG[sym] || null;
}

module.exports = { ASSET_CONFIG, STARTER_CRYPTO_ASSETS, getAssetConfig };
