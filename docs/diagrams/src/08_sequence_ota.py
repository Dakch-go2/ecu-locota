"""OTA жаңартудың тізбектілік диаграммасы (matplotlib)."""
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
plt.rcParams["font.family"] = "DejaVu Sans"
actors = ["Инженер", "Веб-сервер", "Қолтаңба\nмодулі", "REST API", "Көлік агенті", "ЭБА (A/B)"]
X = [1, 3.3, 5.6, 7.9, 10.2, 12.5]
msgs = [
 (0,1,"Аударманы бекіту, «Пакет жинау»"),(1,2,"manifest (SHA-256)"),(2,1,"Ed25519 қолтаңба",True),
 (0,1,"OTA науқанын құру"),(4,3,"POST /check-update (HMAC, nonce, ts)"),(3,4,"manifest + signature",True),
 (4,4,"Қолтаңба, HW ID, мерзім, anti-rollback"),(4,3,"POST /download/{id}"),(3,4,"AES-256-GCM шифрмәтін",True),
 (4,4,"Дешифрлау + SHA-256 тексеру"),(4,5,"Белсенді емес слотқа жазу"),(5,4,"self-test OK",True),
 (4,5,"Слотты ауыстыру (B белсенді)"),(4,3,"POST /report {installed}"),(3,1,"Науқан күйін жаңарту + аудит"),
]
H = len(msgs)*0.62+1.6
fig, ax = plt.subplots(figsize=(14, H)); ax.set_xlim(0, 13.6); ax.set_ylim(-H+0.4, 0.8); ax.axis("off")
for x,a in zip(X,actors):
    ax.add_patch(plt.Rectangle((x-0.85,-0.15),1.7,0.85,fc="#fff5f6",ec="#c8102e",lw=1.4))
    ax.text(x,0.27,a,ha="center",va="center",fontsize=10,weight="bold")
    ax.plot([x,x],[-0.15,-H+0.5],ls="--",c="#a0aec0",lw=1)
y=-0.7
for m in msgs:
    a,b,t=m[0],m[1],m[2]; ret=len(m)>3
    if a==b:
        ax.annotate("",xy=(X[a]+0.05,y-0.25),xytext=(X[a]+0.05,y),arrowprops=dict(arrowstyle="->",connectionstyle="bar,fraction=-0.6",color="#1f8a4c"))
        ax.text(X[a]+0.75,y-0.12,t,fontsize=8.5,va="center",color="#1f8a4c")
    else:
        ax.annotate("",xy=(X[b],y),xytext=(X[a],y),arrowprops=dict(arrowstyle="->",color="#4a5568",ls="--" if ret else "-",lw=1.2))
        ax.text((X[a]+X[b])/2,y+0.09,t,ha="center",fontsize=8.5)
    y-=0.62
fig.savefig("../08_sequence_ota.png",dpi=150,bbox_inches="tight"); print("ok")
