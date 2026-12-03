using System.Buffers.Binary;
using System.Net.Sockets;

internal static class DnsTcp
{
    public static int Read(Socket socket, Span<byte> buffer)
    {
        Span<byte> prefix = stackalloc byte[2];
        if (!ReadExact(socket, prefix))
            return 0;
        int length = BinaryPrimitives.ReadUInt16BigEndian(prefix);
        return length <= buffer.Length && ReadExact(socket, buffer[..length]) ? length : 0;
    }

    public static void Write(Socket socket, ReadOnlySpan<byte> packet)
    {
        Span<byte> prefix = stackalloc byte[2];
        BinaryPrimitives.WriteUInt16BigEndian(prefix, (ushort)packet.Length);
        WriteExact(socket, prefix);
        WriteExact(socket, packet);
    }

    private static bool ReadExact(Socket socket, Span<byte> buffer)
    {
        while (!buffer.IsEmpty)
        {
            int received = socket.Receive(buffer);
            if (received == 0)
                return false;
            buffer = buffer[received..];
        }
        return true;
    }

    private static void WriteExact(Socket socket, ReadOnlySpan<byte> buffer)
    {
        while (!buffer.IsEmpty)
        {
            int sent = socket.Send(buffer);
            if (sent == 0)
                throw new SocketException((int)SocketError.ConnectionReset);
            buffer = buffer[sent..];
        }
    }
}
