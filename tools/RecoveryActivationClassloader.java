import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.lang.reflect.*;
import java.util.*;
import java.util.jar.*;

public final class RecoveryActivationClassloader {
    static void require(boolean ok, String message) {
        if (!ok) throw new IllegalStateException(message);
    }
    static Set<String> classes(Path path) throws IOException {
        Set<String> names = new TreeSet<>();
        try (JarFile jar = new JarFile(path.toFile())) {
            jar.stream().map(JarEntry::getName)
                .filter(n -> n.endsWith(".class") && !n.startsWith("META-INF/") && !n.endsWith("module-info.class"))
                .map(n -> n.substring(0,n.length()-6).replace('/','.')).forEach(names::add);
        }
        return names;
    }
    static void probe(String label, Path first, Path second) throws Exception {
        Set<String> left=classes(first), right=classes(second);
        Set<String> all=new TreeSet<>(left);
        all.addAll(right);
        Set<String> duplicates=new TreeSet<>(left);
        duplicates.retainAll(right);
        require(all.size()==42 && duplicates.size()==31,"unexpected class set");
        try (URLClassLoader loader=new URLClassLoader(new URL[]{first.toUri().toURL(),second.toUri().toURL()},ClassLoader.getPlatformClassLoader())) {
            Thread thread=Thread.currentThread();
            ClassLoader previous=thread.getContextClassLoader();
            thread.setContextClassLoader(loader);
            try {
                for(String name: all) {
                    Class<?> c=Class.forName(name,false,loader);
                    Path actual=Path.of(c.getProtectionDomain().getCodeSource().getLocation().toURI()).toRealPath();
                    Path expected=(left.contains(name)?first:second).toRealPath();
                    require(c.getClassLoader()==loader && actual.equals(expected),"class source mismatch "+name);
                    c.getDeclaredMethods();
                    c.getDeclaredConstructors();
                    c.getDeclaredFields();
                    System.out.println("ACTIVATION_CLASS|"+label+"|"+name+"|"+actual.getFileName());
                }
                Class<?> mime=loader.loadClass("javax.activation.MimeType");
                Object value=mime.getConstructor(String.class).newInstance("text/plain; charset=UTF-8");
                require("text/plain".equals(mime.getMethod("getBaseType").invoke(value)),"MIME base type");
                require("UTF-8".equals(mime.getMethod("getParameter",String.class).invoke(value,"charset")),"MIME charset");
                Class<?> map=loader.loadClass("javax.activation.MimetypesFileTypeMap");
                Object mapping=map.getConstructor().newInstance();
                map.getMethod("addMimeTypes",String.class).invoke(mapping,"application/x-negreco nrd");
                require("application/x-negreco".equals(map.getMethod("getContentType",String.class).invoke(mapping,"test.nrd")),"MIME mapping");
                Class<?> mail=loader.loadClass("javax.activation.MailcapCommandMap");
                Object commands=mail.getConstructor().newInstance();
                mail.getMethod("addMailcap",String.class).invoke(commands,"application/x-negreco;; x-java-view=com.example.View");
                Object command=mail.getMethod("getCommand",String.class,String.class).invoke(commands,"application/x-negreco","view");
                require(command!=null,"mailcap command missing");
                Class<?> ds=loader.loadClass("javax.activation.DataSource");
                byte[] expected="NegrecoDroid activation probe".getBytes(StandardCharsets.UTF_8);
                Object source=java.lang.reflect.Proxy.newProxyInstance(loader,new Class<?>[]{ds},(o,m,args)-> {
                    switch(m.getName()) {
                        case "getInputStream": return new ByteArrayInputStream(expected);
                        case "getContentType": return "application/octet-stream";
                        case "getName": return "probe";
                        case "getOutputStream": throw new IOException("read-only probe");
                        default: throw new UnsupportedOperationException(m.getName());
                    }
                });
                Class<?> handler=loader.loadClass("javax.activation.DataHandler");
                Object instance=handler.getConstructor(ds).newInstance(source);
                ByteArrayOutputStream out=new ByteArrayOutputStream();
                handler.getMethod("writeTo",OutputStream.class).invoke(instance,out);
                require(Arrays.equals(expected,out.toByteArray()),"DataHandler bytes changed");
                System.out.println("ACTIVATION_CLASSLOADER_PASS|"+label+"|classes=42|duplicates=31|mime=PASS|mailcap=PASS|datahandler=PASS");
            } finally { thread.setContextClassLoader(previous); }
        }
    }
    public static void main(String[] args) throws Exception {
        require(args.length==3,"expected old, new, api JARs");
        Path old=Path.of(args[0]), candidate=Path.of(args[1]), api=Path.of(args[2]);
        probe("old-first",old,api);
        probe("api-before-old",api,old);
        probe("candidate-first",candidate,api);
        probe("api-before-candidate",api,candidate);
        System.out.println("ACTIVATION_CLASSLOADER_MATRIX=4/4");
    }
}
