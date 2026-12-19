package com.suhoan.overlight;

import java.io.IOException;
import java.net.InetAddress;
import java.net.NetworkInterface;

public final class Endpoints {
    private static volatile int adminPort = -1;

    private Endpoints() {}

    public static void adminPort(int port) {
        adminPort = port;
    }

    public static void checkTarget(String host, int port) {
        if (port != adminPort) return;
        try {
            for (InetAddress address : InetAddress.getAllByName(host)) {
                if (address.isLoopbackAddress() || address.isAnyLocalAddress() || NetworkInterface.getByInetAddress(address) != null) {
                    throw new IllegalArgumentException("目标指向本机管理页。请填写要发布的应用端口，避免公开管理权限。");
                }
            }
        } catch (IOException failure) {
            throw new IllegalArgumentException("无法确认目标地址，请检查主机名和 DNS 设置。", failure);
        }
    }
}
