namespace RakNet {
    class RakString {
        RakString& operator=(const RakString&);
        bool operator==(const RakString&) const;
        int operator[](int) const;
    }
    RakString* GetString();
}

class QueryPred {
    void Inspect(ShaderConstantSet::DataVecInfo&);
    bool operator()(cEntity*) const;
    bool operator()(int) const;
}

class ShaderConstantSet {
    struct DataVecInfo;
    value ColourInfo {
        float r;
        float g;
    }
    void SetData(DataVecInfo&);
    ColourInfo GetColour() const;
}

void ReadInfo(ShaderConstantSet::DataVecInfo&);
