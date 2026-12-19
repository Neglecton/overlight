package com.suhoan.overlight;

import java.nio.file.Path;

record Options(Path directory, String host, Integer port, boolean open) {
    static Options parse(String[] args) {
        Path directory = Path.of("data");
        String host = null;
        Integer port = null;
        boolean open = false;
        for (int i = 0; i < args.length; i++) {
            switch (args[i]) {
                case "--data" -> directory = Path.of(value(args, ++i));
                case "--host" -> {
                    host = value(args, ++i);
                    if (!host.equals("127.0.0.1") && !host.equals("0.0.0.0")) {
                        throw new IllegalArgumentException("管理地址限 127.0.0.1 或 0.0.0.0。");
                    }
                }
                case "--port" -> {
                    String text = value(args, ++i);
                    if (!text.matches("[0-9]{1,5}") || (port = Integer.parseInt(text)) > 65535) {
                        throw new IllegalArgumentException("请指定 1 到 65535 的端口，或使用 0 自动分配。");
                    }
                }
                case "--open" -> open = true;
                case "--no-open" -> open = false;
                case "--no-watch" -> { }
                default -> throw new IllegalArgumentException("启动参数无法识别，使用 --help 查看可用参数。");
            }
        }
        return new Options(directory.toAbsolutePath().normalize(), host, port, open);
    }

    private static String value(String[] args, int i) {
        if (i >= args.length || args[i].isBlank() || args[i].startsWith("--")) {
            throw new IllegalArgumentException("启动参数缺少值，请使用 --help 查看示例。");
        }
        return args[i];
    }
}
