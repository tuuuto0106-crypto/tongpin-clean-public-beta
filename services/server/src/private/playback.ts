import { toPublicRoom, type Room } from '../types.js';

export function project(room: Room, now = Date.now()) {
  const p = toPublicRoom(room).playback;
  if (!p) return { status: 'no_data', ageMs: null, playback: null };
  const stamp = p.publishedAt;
  if (!stamp || !Number.isSafeInteger(stamp) || stamp < 0 || stamp > now)
    return { status: 'unknown', ageMs: null, playback: null };
  const ageMs = now - stamp;
  if (ageMs >= 15_000) return { status: 'stale', ageMs, playback: null };
  if (!p.packageName && p.title === '等待播放器' && !p.durationMs)
    return { status: 'waiting_player', ageMs, playback: null };

  // Never spread the upstream objects into either MCP response channel.
  return {
    status: 'ready',
    ageMs,
    playback: {
      title: p.title,
      artist: p.artist,
      album: p.album || null,
      player: p.playerName === p.packageName ? null : p.playerName || null,
      playing: p.playing,
      positionMs: p.positionMs,
      durationMs: p.durationMs || null,
      lyric: p.lyric || null,
      nextLyric: p.nextLyric || null,
      lyricsSynced: !!p.lyricsSynced
    }
  };
}
