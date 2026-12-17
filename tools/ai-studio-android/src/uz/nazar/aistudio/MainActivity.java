package uz.nazar.aistudio;
import android.app.Activity;
import android.os.Bundle;
import android.content.Intent;
import android.net.Uri;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.view.Gravity;
import android.widget.LinearLayout;
import android.widget.TextView;
import android.widget.Button;
import android.widget.Toast;
import android.content.ActivityNotFoundException;

public class MainActivity extends Activity {
 private static final String STUDIO = "https://ai-development-studio-nazar.bakedivy1.chatgpt.site";
 private int dp(float v){return (int)(v*getResources().getDisplayMetrics().density+0.5f);}
 private TextView text(String value,int size,int color,boolean bold){TextView t=new TextView(this);t.setText(value);t.setTextColor(color);t.setTextSize(size);if(bold)t.setTypeface(Typeface.DEFAULT,Typeface.BOLD);return t;}
 private GradientDrawable bg(int color,int radius){GradientDrawable d=new GradientDrawable();d.setColor(color);d.setCornerRadius(dp(radius));return d;}
 private void openStudio(){try{startActivity(new Intent(Intent.ACTION_VIEW,Uri.parse(STUDIO)));}catch(ActivityNotFoundException e){Toast.makeText(this,"Brauzer topilmadi",Toast.LENGTH_LONG).show();}}
 @Override public void onCreate(Bundle saved){super.onCreate(saved);getWindow().setStatusBarColor(Color.rgb(12,17,27));getWindow().setNavigationBarColor(Color.rgb(12,17,27));
  LinearLayout root=new LinearLayout(this);root.setOrientation(LinearLayout.VERTICAL);root.setGravity(Gravity.CENTER_VERTICAL);root.setPadding(dp(26),dp(48),dp(26),dp(48));root.setBackgroundColor(Color.rgb(12,17,27));
  TextView brand=text("NAZAR  /  CLOUD",13,Color.rgb(79,222,171),true);root.addView(brand);brand.setPadding(0,0,0,dp(20));
  TextView title=text("AI Studio",37,Color.WHITE,true);root.addView(title);title.setPadding(0,0,0,dp(10));
  TextView subtitle=text("Codex va Claude yordamida loyihani masofadan boshqaring.",17,Color.rgb(158,173,191),false);root.addView(subtitle);subtitle.setPadding(0,0,0,dp(30));
  LinearLayout panel=new LinearLayout(this);panel.setOrientation(LinearLayout.VERTICAL);panel.setPadding(dp(19),dp(19),dp(19),dp(19));panel.setBackground(bg(Color.rgb(22,32,47),16));root.addView(panel);
  for(String item:new String[]{"Codex — texnik topshiriq va kod","Claude — mustaqil ekspertiza","Siz — tasdiqlash va nazorat"}){TextView row=text(item,15,Color.rgb(222,232,245),false);row.setPadding(0,dp(9),0,dp(9));panel.addView(row);}
  Button button=new Button(this);button.setText("AI Studio'ni ochish");button.setAllCaps(false);button.setTextSize(17);button.setTextColor(Color.rgb(8,30,24));button.setBackground(bg(Color.rgb(79,222,171),12));LinearLayout.LayoutParams p=new LinearLayout.LayoutParams(-1,dp(54));p.topMargin=dp(25);root.addView(button,p);button.setOnClickListener(new android.view.View.OnClickListener(){public void onClick(android.view.View v){openStudio();}});
  TextView note=text("Xavfsiz ChatGPT kirishi telefon brauzerida ochiladi. Internet talab qilinadi.",13,Color.rgb(139,154,175),false);note.setPadding(0,dp(16),0,0);root.addView(note);setContentView(root);
 }
}
