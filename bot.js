require("dotenv").config();
const TelegramBot = require("node-telegram-bot-api");
const { Pool } = require("pg");

const BOT_TOKEN = process.env.TELEGRAM_BOT_TOKEN;
const ADMIN_TELEGRAM_ID = Number(process.env.ADMIN_TELEGRAM_ID);

if (!BOT_TOKEN) {
  console.error("Missing TELEGRAM_BOT_TOKEN in environment variables.");
  process.exit(1);
}

if (!ADMIN_TELEGRAM_ID) {
  console.error("Missing ADMIN_TELEGRAM_ID in environment variables.");
  process.exit(1);
}

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl:
    process.env.NODE_ENV === "production"
      ? { rejectUnauthorized: false }
      : false,
});

const bot = new TelegramBot(BOT_TOKEN, { polling: true });

// Track users currently entering their Nikofy username
const awaitingUsername = new Set();

function isAdmin(msg) {
  return Number(msg.from?.id) === ADMIN_TELEGRAM_ID;
}

function normalizeHandle(input) {
  return input.trim().replace(/^@+/, "").toLowerCase();
}

async function getActiveCampaign() {
  const res = await pool.query(
    `SELECT * FROM earn_campaigns WHERE status = 'ACTIVE' ORDER BY id DESC LIMIT 1`
  );
  return res.rows[0] || null;
}

async function getParticipant(telegramId) {
  const res = await pool.query(
    `SELECT * FROM earn_participants WHERE telegram_id = $1`,
    [telegramId]
  );
  return res.rows[0] || null;
}

async function getUserRank(telegramId) {
  const res = await pool.query(
    `
    WITH ranked AS (
      SELECT
        telegram_id,
        total_xp,
        RANK() OVER (ORDER BY total_xp DESC, joined_at ASC) AS rank
      FROM earn_participants
    )
    SELECT rank, total_xp FROM ranked WHERE telegram_id = $1
    `,
    [telegramId]
  );
  return res.rows[0] || null;
}

// /start
bot.onText(/\/start/, async (msg) => {
  const chatId = msg.chat.id;
  const telegramId = msg.from.id;

  try {
    const existing = await getParticipant(telegramId);
    if (existing) {
      awaitingUsername.delete(telegramId);
      return bot.sendMessage(
        chatId,
        `Welcome back to *Nikofy Watch & Earn*!\n\n` +
          `• Linked Handle: *@${existing.nikofy_username}*\n` +
          `• Total XP: *${existing.total_xp} XP*\n\n` +
          `Use /watch to get the latest official Nikofy video, then send the secret code here to earn XP!`,
        { parse_mode: "Markdown" }
      );
    }

    awaitingUsername.add(telegramId);
    return bot.sendMessage(
      chatId,
      `Welcome to *Nikofy Watch & Earn*!\n\n` +
        `To link your account for campaign rewards, please reply with your *Nikofy.ng username* (for example: \`@yourhandle\` or \`yourhandle\`).\n\n` +
        `Note: One Telegram account can only be linked to one Nikofy account.`,
      { parse_mode: "Markdown" }
    );
  } catch (err) {
    console.error("Error in /start:", err);
    return bot.sendMessage(chatId, "Something went wrong. Please try again.");
  }
});

// /watch
bot.onText(/\/watch/, async (msg) => {
  const chatId = msg.chat.id;

  try {
    const campaign = await getActiveCampaign();
    if (!campaign) {
      return bot.sendMessage(
        chatId,
        "There is no active Watch & Earn campaign right now. Stay tuned for the next one!"
      );
    }

    const codeRes = await pool.query(
      `
      SELECT video_title, youtube_url, xp_reward
      FROM earn_video_codes
      WHERE campaign_id = $1 AND is_active = TRUE
      ORDER BY id DESC
      LIMIT 1
      `,
      [campaign.id]
    );

    const latestVideo = codeRes.rows[0];
    if (!latestVideo) {
      return bot.sendMessage(
        chatId,
        `Campaign *${campaign.title}* is active, but no video code is live yet. Check back soon!`,
        { parse_mode: "Markdown" }
      );
    }

    return bot.sendMessage(
      chatId,
      `🎬 *${latestVideo.video_title}*\n` +
        `🏆 Reward: *+${latestVideo.xp_reward} XP*\n\n` +
        `Watch the video on the official Nikofy channel, find the secret code, and send it directly in this chat:\n` +
        `${latestVideo.youtube_url}`,
      { parse_mode: "Markdown" }
    );
  } catch (err) {
    console.error("Error in /watch:", err);
    return bot.sendMessage(chatId, "Could not fetch the latest video right now.");
  }
});

// /profile
bot.onText(/\/profile/, async (msg) => {
  const chatId = msg.chat.id;
  const telegramId = msg.from.id;

  try {
    const participant = await getParticipant(telegramId);
    if (!participant) {
      return bot.sendMessage(
        chatId,
        "You haven't linked a Nikofy username yet. Send /start to link your account."
      );
    }

    const rankInfo = await getUserRank(telegramId);
    const redeemedRes = await pool.query(
      `SELECT COUNT(*)::int AS count FROM earn_redemptions WHERE telegram_id = $1`,
      [telegramId]
    );

    return bot.sendMessage(
      chatId,
      `👤 *Your Nikofy Earn Profile*\n\n` +
        `• Handle: *@${participant.nikofy_username}*\n` +
        `• Total XP: *${participant.total_xp} XP*\n` +
        `• Current Rank: *#${rankInfo ? rankInfo.rank : "-"}*\n` +
        `• Codes Redeemed: *${redeemedRes.rows[0].count}*`,
      { parse_mode: "Markdown" }
    );
  } catch (err) {
    console.error("Error in /profile:", err);
    return bot.sendMessage(chatId, "Could not load your profile right now.");
  }
});

// /leaderboard
bot.onText(/\/leaderboard/, async (msg) => {
  const chatId = msg.chat.id;
  const telegramId = msg.from.id;

  try {
    const topRes = await pool.query(
      `
      SELECT nikofy_username, total_xp
      FROM earn_participants
      ORDER BY total_xp DESC, joined_at ASC
      LIMIT 10
      `
    );

    if (topRes.rows.length === 0) {
      return bot.sendMessage(chatId, "No participants on the leaderboard yet.");
    }

    const lines = topRes.rows.map((row, idx) => {
      const medal = idx === 0 ? "🥇" : idx === 1 ? "🥈" : idx === 2 ? "🥉" : `#${idx + 1}`;
      return `${medal} *@${row.nikofy_username}* — *${row.total_xp} XP*`;
    });

    const rankInfo = await getUserRank(telegramId);
    let footer = "";
    if (rankInfo) {
      footer = `\n\nYour Position: *#${rankInfo.rank}* (*${rankInfo.total_xp} XP*)`;
    }

    return bot.sendMessage(
      chatId,
      `🏆 *Nikofy Watch & Earn Leaderboard*\n\n${lines.join("\n")}${footer}`,
      { parse_mode: "Markdown" }
    );
  } catch (err) {
    console.error("Error in /leaderboard:", err);
    return bot.sendMessage(chatId, "Could not load the leaderboard right now.");
  }
});

// ADMIN: /newcampaign <PrizePoolNGN> | <Campaign Title>
bot.onText(/\/newcampaign(?:\s+([\s\S]+))?/, async (msg, match) => {
  const chatId = msg.chat.id;
  if (!isAdmin(msg)) return;

  const raw = (match?.[1] || "").trim();
  const parts = raw.split("|").map((s) => s.trim());
  const prizePool = Number(parts[0]);
  const title = parts.slice(1).join(" | ").trim();

  if (!raw || Number.isNaN(prizePool) || prizePool < 0 || !title) {
    return bot.sendMessage(
      chatId,
      "Usage: `/newcampaign 50000 | November Watch & Earn`",
      { parse_mode: "Markdown" }
    );
  }

  try {
    await pool.query(`UPDATE earn_campaigns SET status = 'ENDED', ends_at = NOW() WHERE status = 'ACTIVE'`);
    const res = await pool.query(
      `INSERT INTO earn_campaigns (title, status, prize_pool_ngn) VALUES ($1, 'ACTIVE', $2) RETURNING *`,
      [title, prizePool]
    );

    return bot.sendMessage(
      chatId,
      `✅ Started campaign *#${res.rows[0].id}: ${res.rows[0].title}* (Prize Pool: ₦${Number(prizePool).toLocaleString()}).`,
      { parse_mode: "Markdown" }
    );
  } catch (err) {
    console.error("Error in /newcampaign:", err);
    return bot.sendMessage(chatId, "Failed to start campaign.");
  }
});

// ADMIN: /addcode <CODE> <XP> <YOUTUBE_URL> | <Video Title>
bot.onText(/\/addcode(?:\s+([\s\S]+))?/, async (msg, match) => {
  const chatId = msg.chat.id;
  if (!isAdmin(msg)) return;

  const raw = (match?.[1] || "").trim();
  const [leftSide, videoTitleRaw] = raw.split("|");
  const args = (leftSide || "").trim().split(/\s+/);

  const secretCode = (args[0] || "").trim().toUpperCase();
  const xpReward = Number(args[1]);
  const youtubeUrl = (args[2] || "").trim();
  const videoTitle = (videoTitleRaw || "Official Nikofy Video").trim();

  if (!secretCode || !Number.isInteger(xpReward) || xpReward <= 0 || !youtubeUrl) {
    return bot.sendMessage(
      chatId,
      "Usage: `/addcode NIKOFY2026 100 https://youtu.be/xxxx | How to Buy USDT on Nikofy`",
      { parse_mode: "Markdown" }
    );
  }

  try {
    const campaign = await getActiveCampaign();
    if (!campaign) {
      return bot.sendMessage(
        chatId,
        "No active campaign found. Create one first with `/newcampaign`.",
        { parse_mode: "Markdown" }
      );
    }

    const res = await pool.query(
      `
      INSERT INTO earn_video_codes (campaign_id, video_title, youtube_url, secret_code, xp_reward)
      VALUES ($1, $2, $3, $4, $5)
      RETURNING *
      `,
      [campaign.id, videoTitle, youtubeUrl, secretCode, xpReward]
    );

    return bot.sendMessage(
      chatId,
      `✅ Added code *${res.rows[0].secret_code}* (+${res.rows[0].xp_reward} XP) for *${res.rows[0].video_title}*.`,
      { parse_mode: "Markdown" }
    );
  } catch (err) {
    console.error("Error in /addcode:", err);
    return bot.sendMessage(chatId, "Could not add code (make sure the code is unique).");
  }
});

// ADMIN: /endcampaign
bot.onText(/\/endcampaign/, async (msg) => {
  const chatId = msg.chat.id;
  if (!isAdmin(msg)) return;

  try {
    const campaign = await getActiveCampaign();
    if (!campaign) {
      return bot.sendMessage(chatId, "There is no active campaign to end.");
    }

    await pool.query(
      `UPDATE earn_campaigns SET status = 'ENDED', ends_at = NOW() WHERE id = $1`,
      [campaign.id]
    );

    const leaders = await pool.query(
      `
      SELECT nikofy_username, total_xp
      FROM earn_participants
      ORDER BY total_xp DESC, joined_at ASC
      LIMIT 20
      `
    );

    const listText = leaders.rows.length
      ? leaders.rows
          .map((r, i) => `${i + 1}. @${r.nikofy_username} — ${r.total_xp} XP`)
          .join("\n")
      : "No participants recorded.";

    return bot.sendMessage(
      chatId,
      `🏁 Campaign *${campaign.title}* has ended.\n\nFinal Ranked Standings:\n${listText}`,
      { parse_mode: "Markdown" }
    );
  } catch (err) {
    console.error("Error in /endcampaign:", err);
    return bot.sendMessage(chatId, "Could not end the campaign.");
  }
});

// Handle username binding or secret code submission
bot.on("message", async (msg) => {
  if (!msg.text || msg.text.startsWith("/")) return;

  const chatId = msg.chat.id;
  const telegramId = msg.from.id;
  const text = msg.text.trim();

  try {
    // 1. If user is linking their Nikofy username
    if (awaitingUsername.has(telegramId)) {
      const handle = normalizeHandle(text);
      if (!/^[a-z0-9_]{3,40}$/.test(handle)) {
        return bot.sendMessage(
          chatId,
          "Please enter a valid Nikofy username (letters, numbers, or underscores, 3–40 characters)."
        );
      }

      // Check if handle exists in Nikofy users table
      const userCheck = await pool.query(
        `SELECT id, username FROM users WHERE LOWER(username) = $1 LIMIT 1`,
        [handle]
      );

      if (userCheck.rows.length === 0) {
        return bot.sendMessage(
          chatId,
          `No Nikofy account found for *@${handle}*. Please double-check your username on Nikofy.ng and try again.`,
          { parse_mode: "Markdown" }
        );
      }

      const nikofyUser = userCheck.rows[0];

      // Prevent linking the same Nikofy account to multiple Telegram IDs
      const alreadyLinked = await pool.query(
        `SELECT telegram_id FROM earn_participants WHERE LOWER(nikofy_username) = $1 OR user_id = $2`,
        [handle, nikofyUser.id]
      );

      if (
        alreadyLinked.rows.length > 0 &&
        Number(alreadyLinked.rows[0].telegram_id) !== Number(telegramId)
      ) {
        return bot.sendMessage(
          chatId,
          "That Nikofy username is already linked to another Telegram account."
        );
      }

      await pool.query(
        `
        INSERT INTO earn_participants (telegram_id, telegram_username, user_id, nikofy_username)
        VALUES ($1, $2, $3, $4)
        ON CONFLICT (telegram_id) DO UPDATE
        SET telegram_username = EXCLUDED.telegram_username,
            user_id = EXCLUDED.user_id,
            nikofy_username = EXCLUDED.nikofy_username,
            updated_at = NOW()
        `,
        [telegramId, msg.from.username || null, nikofyUser.id, nikofyUser.username]
      );

      awaitingUsername.delete(telegramId);
      return bot.sendMessage(
        chatId,
        `✅ Linked to *@${nikofyUser.username}*!\n\nUse /watch to see the latest Nikofy YouTube video and drop the secret code here to earn XP.`,
        { parse_mode: "Markdown" }
      );
    }

    // 2. Otherwise treat text as a secret code attempt
    const participant = await getParticipant(telegramId);
    if (!participant) {
      return bot.sendMessage(
        chatId,
        "Please link your Nikofy username first by sending /start."
      );
    }

    if (participant.locked_until && new Date(participant.locked_until) > new Date()) {
      return bot.sendMessage(
        chatId,
        "Too many invalid code attempts. Please wait a few minutes and try again."
      );
    }

    const campaign = await getActiveCampaign();
    if (!campaign) {
      return bot.sendMessage(
        chatId,
        "There is no active Watch & Earn campaign right now."
      );
    }

    const candidateCode = text.toUpperCase();
    const codeRes = await pool.query(
      `
      SELECT * FROM earn_video_codes
      WHERE campaign_id = $1 AND UPPER(secret_code) = $2 AND is_active = TRUE
      LIMIT 1
      `,
      [campaign.id, candidateCode]
    );

    if (codeRes.rows.length === 0) {
      const nextAttempts = (participant.failed_attempts || 0) + 1;
      const shouldLock = nextAttempts >= 5;

      await pool.query(
        `
        UPDATE earn_participants
        SET failed_attempts = $1,
            locked_until = $2,
            updated_at = NOW()
        WHERE telegram_id = $3
        `,
        [
          shouldLock ? 0 : nextAttempts,
          shouldLock ? new Date(Date.now() + 10 * 60 * 1000) : null,
          telegramId,
        ]
      );

      return bot.sendMessage(
        chatId,
        shouldLock
          ? "Too many incorrect attempts. Try again in 10 minutes."
          : "❌ Invalid or expired secret code. Watch the video carefully and try again!"
      );
    }

    const codeRow = codeRes.rows[0];
    const client = await pool.connect();

    try {
      await client.query("BEGIN");

      const dupCheck = await client.query(
        `SELECT id FROM earn_redemptions WHERE telegram_id = $1 AND code_id = $2`,
        [telegramId, codeRow.id]
      );

      if (dupCheck.rows.length > 0) {
        await client.query("ROLLBACK");
        return bot.sendMessage(
          chatId,
          "⚠️ You have already claimed XP for this secret code."
        );
      }

      await client.query(
        `
        INSERT INTO earn_redemptions (telegram_id, code_id, xp_awarded)
        VALUES ($1, $2, $3)
        `,
        [telegramId, codeRow.id, codeRow.xp_reward]
      );

      const updatedPart = await client.query(
        `
        UPDATE earn_participants
        SET total_xp = total_xp + $1,
            failed_attempts = 0,
            locked_until = NULL,
            updated_at = NOW()
        WHERE telegram_id = $2
        RETURNING total_xp
        `,
        [codeRow.xp_reward, telegramId]
      );

      await client.query("COMMIT");

      const rankInfo = await getUserRank(telegramId);
      return bot.sendMessage(
        chatId,
        `🎉 *Code Unlocked!*\n\n` +
          `• Earned: *+${codeRow.xp_reward} XP*\n` +
          `• Total XP: *${updatedPart.rows[0].total_xp} XP*\n` +
          `• Current Rank: *#${rankInfo ? rankInfo.rank : "-"}*`,
        { parse_mode: "Markdown" }
      );
    } catch (txErr) {
      await client.query("ROLLBACK");
      throw txErr;
    } finally {
      client.release();
    }
  } catch (err) {
    console.error("Error handling message:", err);
    return bot.sendMessage(chatId, "Something went wrong while processing your message.");
  }
});

console.log("Nikofy Watch & Earn Telegram bot is running...");
