package android.os;

import android.content.res.AssetFileDescriptor;

/**
 * コンパイル専用のスタブ。android.os.UpdateEngine は @SystemApi のため
 * 公開 SDK の android.jar に無い。実行時は端末のフレームワークの実体が使われる。
 * APK には含めない（build.ps1 で classpath にだけ載せる）。
 */
public class UpdateEngine {
    public UpdateEngine() { throw new RuntimeException("stub"); }
    public boolean bind(UpdateEngineCallback callback, Handler handler) { throw new RuntimeException("stub"); }
    public boolean bind(UpdateEngineCallback callback) { throw new RuntimeException("stub"); }
    public void applyPayload(String url, long offset, long size, String[] headerKeyValuePairs) { throw new RuntimeException("stub"); }
    public void applyPayload(AssetFileDescriptor assetFd, String[] headerKeyValuePairs) { throw new RuntimeException("stub"); }
    public void cancel() { throw new RuntimeException("stub"); }
    public void suspend() { throw new RuntimeException("stub"); }
    public void resume() { throw new RuntimeException("stub"); }
    public void resetStatus() { throw new RuntimeException("stub"); }
    public boolean unbind() { throw new RuntimeException("stub"); }
}
