import { z } from 'zod/v4';
import type { RoomStore } from '../store.js';
import { commandExpired, type Room, type PlaybackCommand } from '../types.js';
import { control, notes, scope, type Config } from './config.js';
import { project } from './playback.js';

const position = z.int().min(0).max(2147483647).describe('毫秒，从歌曲开头算起');
const label = z.string().trim().min(1).max(160);
const playback = z.strictObject({
  command: z.enum(['play', 'resume', 'pause', 'previous', 'next', 'seek']),
  positionMs: position.optional()
});
const search = z.strictObject({ title: label, artist: label.optional() });
const note = z.strictObject({ text: z.string().trim().min(1).max(500), positionMs: position.optional() });

function tool(name: string, title: string, description: string, permission: string, schema: z.ZodObject) {
  const securitySchemes = [{ type: 'oauth2', scopes: [scope, permission] }];
  return {
    name,
    title,
    description,
    inputSchema: {
      ...z.toJSONSchema(schema, { io: 'input' }),
      type: 'object' as const,
      additionalProperties: false
    },
    annotations: {
      readOnlyHint: false,
      destructiveHint: permission === notes,
      idempotentHint: false,
      openWorldHint: permission === control
    },
    securitySchemes,
    _meta: { securitySchemes }
  };
}

export const actions = [
  tool(
    'set_playback_command',
    '控制当前播放器',
    '播放 play、继续 resume、暂停 pause、上一首 previous、下一首 next 或跳转 seek。仅 seek 必填 positionMs。仅按用户明确要求调用，queued 后用 get_room 核对，不要重复发送。',
    control,
    playback
  ),
  tool(
    'search_and_play',
    '搜索并播放',
    '按歌名和可选歌手请求手机搜索并播放，可能打开音乐应用。queued 仅表示排队，需用 get_room 核对执行结果和实际曲名。',
    control,
    search
  ),
  tool(
    'add_listening_note',
    '添加听歌笔记',
    '仅在用户要求记录时添加房间成员可见的笔记。默认记录当前进度，最多保留最近 200 条。',
    notes,
    note
  )
];

export type BoundStore = Pick<RoomStore, 'authenticate'> & Partial<Pick<RoomStore, 'setCommand' | 'addNote'>>;
export type Action =
  | { kind: 'command'; command: Omit<PlaybackCommand, 'id' | 'createdAt'> }
  | { kind: 'note'; note: z.infer<typeof note> };

export function parseAction(name: string, args: unknown): Action | undefined {
  if (name === 'set_playback_command') {
    const p = playback.safeParse(args).data;
    if (!p || (p.command === 'seek') !== (p.positionMs !== undefined)) return;
    return {
      kind: 'command',
      command: { type: p.command === 'resume' ? 'play' : p.command, positionMs: p.positionMs }
    };
  }
  if (name === 'search_and_play') {
    const p = search.safeParse(args).data;
    if (p)
      return {
        kind: 'command',
        command: { type: 'search_play', ...p, query: [p.title, p.artist].filter(Boolean).join(' ') }
      };
  }
  if (name === 'add_listening_note') {
    const p = note.safeParse(args).data;
    if (p) return { kind: 'note', note: p };
  }
}

export function receipt(room: Room) {
  const pending = room.pendingCommand;
  if (pending)
    return {
      commandId: pending.id,
      status: commandExpired(pending)
        ? 'expired'
        : room.lastCommandResult?.commandId === pending.id
          ? room.lastCommandResult.status
          : 'queued'
    };
  const r = room.lastCommandResult;
  return r ? { commandId: r.commandId, status: r.status } : null;
}

export async function perform(store: BoundStore, c: Config, action: Action) {
  const room = store.authenticate(c.code, c.secret);
  const view = project(room);
  const command = action.kind === 'command' ? action.command : undefined;
  const canStart = command?.type === 'search_play' || command?.type === 'play';
  if (view.status !== 'ready' && !(canStart && view.status === 'waiting_player'))
    return { error: 'NO_FRESH_PLAYBACK' };
  const pos = action.kind === 'note' ? action.note.positionMs : action.command.positionMs;
  if (pos !== undefined && view.playback?.durationMs && pos > view.playback.durationMs)
    return { error: 'POSITION_OUT_OF_RANGE' };
  if (action.kind === 'note') {
    if (!store.addNote) throw new Error();
    const positionMs = pos ?? view.playback!.positionMs;
    await store.addNote(c.code, c.secret, action.note.text, positionMs);
    return { status: 'saved', positionMs };
  }
  if (!store.setCommand) throw new Error();
  if (room.pendingCommand && !commandExpired(room.pendingCommand)) return { error: 'COMMAND_PENDING' };
  // RoomStore installs the command synchronously before waiting for disk persistence.
  const saving = store.setCommand(c.code, c.secret, { ...action.command, expiresAt: Date.now() + 30000 });
  const id = room.pendingCommand?.id;
  await saving;
  if (!id) throw new Error();
  return { status: 'queued', commandId: id };
}
