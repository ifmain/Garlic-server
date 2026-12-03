package lab.garlic.tunprobe;
import android.app.Activity;
import android.os.Bundle;
import android.net.*;
import android.util.Log;
import java.io.*;
import java.net.*;
import java.util.*;

public class Probe extends Activity {
    @Override public void onCreate(Bundle bundle) {
        super.onCreate(bundle);
        int port=getIntent().getIntExtra("port",0);
        String trial=getIntent().getStringExtra("trial");
        new Thread(() -> {
            String stage="vpn";
            try {
                ConnectivityManager cm=getSystemService(ConnectivityManager.class);
                NetworkCapabilities caps=cm.getNetworkCapabilities(cm.getActiveNetwork());
                if (caps==null || !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) throw new IOException("VPN inactive");
                byte[] query={98,66,1,0,0,1,0,0,0,0,0,0,9,'l','o','c','a','l','h','o','s','t',0,0,1,0,1};
                InetAddress virtual;
                stage="dns";
                try(DatagramSocket udp=new DatagramSocket()){
                    udp.setSoTimeout(3500);
                    udp.send(new DatagramPacket(query,query.length,InetAddress.getByName("1.1.1.1"),53));
                    byte[] data=new byte[2048];
                    DatagramPacket reply=new DatagramPacket(data,data.length);
                    udp.receive(reply);
                    if (reply.getLength()<16 || data[0]!=98 || data[1]!=66 || (data[2]&128)==0)throw new IOException("invalid DNS");
                    byte[] ip=Arrays.copyOfRange(data,reply.getLength()-4,reply.getLength());
                    if ((ip[0]&255)!=198 || ((ip[1]&254)!=18))throw new IOException("response outside virtual DNS subnet");
                    virtual=InetAddress.getByAddress(ip);
                }
                long start=android.os.SystemClock.elapsedRealtime();
                try(Socket socket=new Socket()){
                    stage="connect";
                    socket.connect(new InetSocketAddress(virtual,port),3500);socket.setSoTimeout(3500);
                    byte[] data=new byte[8192],reply=new byte[8192];
                    new java.security.SecureRandom().nextBytes(data);
                    stage="echo";
                    socket.getOutputStream().write(data);
                    new DataInputStream(socket.getInputStream()).readFully(reply);
                    if (!Arrays.equals(data,reply))throw new IOException("payload mismatch");
                }
                Log.i("GarlicTunnelTest",trial+" OK "+(android.os.SystemClock.elapsedRealtime()-start));
            } catch(Exception e){Log.i("GarlicTunnelTest",trial+" ERROR "+stage+" "+e.getClass().getSimpleName());}
            finally{runOnUiThread(this::finish);}
        }).start();
    }
}
