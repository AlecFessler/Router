const std = @import("std");
const Router = @import("router");

const WireView = Router.Meta.View.View;

const Header = struct {
    id: u16,
    flags: u16,
    questions: u16,
    answers: u16,
    authority: u16,
    additional: u16,
};

const QuestionFields = struct {
    wire_name: []const u8,
    qtype: u16,
    class: u16,
};

const AnswerFields = struct {
    name_pointer: u16,
    qtype: u16,
    class: u16,
    ttl: u32,
    length: u16,
};

const Opt = struct {
    root_name: u8,
    record_type: u16,
    payload_size: u16,
    extended_rcode: u8,
    version: u8,
    flags: u16,
    length: u16,
};

const AnswerView = WireView(AnswerFields);
const HeaderView = WireView(Header);
const OptView = WireView(Opt);
const QuestionView = WireView(QuestionFields);

pub const Question = struct {
    header: HeaderView,
    fields: QuestionView,
    labels: [253]u8,
    name_len: usize,
    edns_flags: ?u16,

    pub fn name(self: *const Question) []const u8 {
        return self.labels[0..self.name_len];
    }

    pub fn answer(self: *const Question, out: []u8, rcode: u4) ![]u8 {
        var writer: std.Io.Writer = .fixed(out);
        const qtype = self.fields.get(.qtype);
        const class = self.fields.get(.class);
        const size: u16 = if (rcode != 0 or class != 1) 0 else switch (qtype) {
            1 => 4,
            28 => 16,
            else => 0,
        };
        try HeaderView.serialize(.{
            .id = self.header.get(.id),
            .flags = 0x8080 | (self.header.get(.flags) & 0x0110) | @as(u16, rcode),
            .questions = 1,
            .answers = @intFromBool(size != 0),
            .authority = 0,
            .additional = @intFromBool(self.edns_flags != null),
        }, &writer);
        try QuestionView.serialize(.{
            .wire_name = self.fields.get(.wire_name),
            .qtype = qtype,
            .class = class,
        }, &writer);

        if (size != 0) {
            try AnswerView.serialize(.{
                .name_pointer = 0xc00c,
                .qtype = qtype,
                .class = class,
                .ttl = 60,
                .length = size,
            }, &writer);
            try writer.splatByteAll(0, size);
        }

        if (self.edns_flags) |flags| {
            try OptView.serialize(.{
                .root_name = 0,
                .record_type = 41,
                .payload_size = 1232,
                .extended_rcode = 0,
                .version = 0,
                .flags = flags & 0x8000,
                .length = 0,
            }, &writer);
        }
        return writer.buffered();
    }
};

pub fn parse(message: []const u8) !Question {
    var reader: std.Io.Reader = .fixed(message);
    var header: HeaderView = undefined;
    header.takeFields(.id, .additional, &reader) catch return error.InvalidQuestion;
    try validate(header);

    var question: Question = .{
        .header = header,
        .fields = undefined,
        .labels = undefined,
        .name_len = 0,
        .edns_flags = null,
    };

    const name_start = reader.seek;
    var cursor = name_start;
    while (cursor < message.len) {
        const len = message[cursor];
        cursor += 1;
        if (len == 0) break;
        if (len > 63 or cursor + len >= message.len) return error.InvalidQuestion;
        if (question.name_len + @intFromBool(question.name_len != 0) + len > question.labels.len)
            return error.InvalidQuestion;

        if (question.name_len != 0) {
            question.labels[question.name_len] = '.';
            question.name_len += 1;
        }
        for (message[cursor..][0..len]) |byte| {
            // Keep binary label bytes distinct from the DNS label separator.
            question.labels[question.name_len] = if (std.ascii.isAlphanumeric(byte) or byte == '-' or byte == '_')
                std.ascii.toLower(byte)
            else
                '%';
            question.name_len += 1;
        }
        cursor += len;
    }

    question.fields.takeBytes(.wire_name, cursor - name_start, &reader) catch return error.InvalidQuestion;
    question.fields.takeFields(.qtype, .class, &reader) catch return error.InvalidQuestion;

    if (header.get(.answers) == 0 and header.get(.authority) == 0 and header.get(.additional) == 1) {
        var opt: OptView = undefined;
        opt.takeFields(.root_name, .length, &reader) catch return question;
        if (opt.get(.root_name) == 0 and opt.get(.record_type) == 41 and opt.get(.version) == 0 and
            message.len - reader.seek == opt.get(.length))
        {
            question.edns_flags = opt.get(.flags);
        }
    }
    return question;
}

fn validate(header: HeaderView) !void {
    if (header.get(.flags) & 0x7800 != 0 or header.get(.questions) != 1)
        return error.InvalidQuestion;
}
