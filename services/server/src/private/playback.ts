import { toPublicRoom, type Room } from '../types.js';

export const matchStates = ['waiting', 'loading', 'matched', 'not_found', 'unavailable', 'instrumental', 'unknown'] as const;
const legacyStates = new Map<string, typeof matchStates[number]>([
  ['LRCLIB', 'matched'], ['等待同步歌词', 'waiting'], ['歌词加载中…', 'loading'],
  ['暂未找到同步歌词', 'not_found'], ['歌词服务暂不可用', 'unavailable'], ['纯音乐', 'instrumental']
]);
const sourcePattern = /^(?:LRCLIB|酷狗媒体会话|手动导入歌词|(?:QQ 音乐|酷狗音乐|网易云音乐)?(?:界面|屏幕识别))$/;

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
      lyricsSynced: !!p.lyricsSynced,
      lyricsSource: p.lyricsSource && sourcePattern.test(p.lyricsSource) ? p.lyricsSource : null,
      lyricsMatchStatus: matchStates.find(s => s === p.lyricsMatchStatus)
        ?? legacyStates.get(p.lyricsSource ?? '') ?? 'unknown'
    }
  };
}
